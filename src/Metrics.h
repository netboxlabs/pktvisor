/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once
#include "MetricLabels.h"
#include "PrometheusSerializer.h"
#include <nlohmann/json.hpp>
#include <sstream>
#include <timer.hpp>
#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Woverflow"
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wrange-loop-analysis"
#pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#endif
#include <cpc_sketch.hpp>
#include <frequent_items_sketch.hpp>
#include <kll_sketch.hpp>
#include <opentelemetry/proto/metrics/v1/metrics.pb.h>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif
#include <array>
#include <chrono>
#include <math.h>
#include <memory>
#include <mutex>
#include <regex>
#include <set>
#include <shared_mutex>
#include <type_traits>
#include <vector>

#define HIST_MIN_EXP -9
#define HIST_MAX_EXP 18
#define HIST_LOG_BUCK 18
#define HIST_N_BUCKETS (HIST_LOG_BUCK * (HIST_MAX_EXP - HIST_MIN_EXP))

namespace visor {

using json = nlohmann::json;
using namespace opentelemetry::proto;
using namespace std::chrono;

struct comparator {
    template <typename T>
    // Comparator function
    bool operator()(const T &l, const T &r) const
    {
        if (l.second != r.second) {
            return l.second > r.second;
        }
        return l.first > r.first;
    }
};

static inline uint64_t timespec_to_uint64(timespec &stamp)
{
    return stamp.tv_sec * 1000000000ULL + stamp.tv_nsec;
}

template <typename DataPoint>
inline void add_label_attributes(DataPoint *data_point, const LabelMap &labels)
{
    for (const auto &label : labels) {
        auto attribute = data_point->add_attributes();
        attribute->set_key(label.first);
        attribute->mutable_value()->set_string_value(utf8_label_value(label.second));
    }
}

// Single source of truth for the SLA quantiles pktvisor reports, in the order
// get_quantiles() produces them. Each emit path (JSON, Prometheus, OpenTelemetry)
// derives its label/rank from this table, so values and labels can never desync.
struct QuantileSpec {
    double rank;            // normalized rank, used to query the sketch and for OTEL
    const char *json_key;   // to_json field name, e.g. "p50"
    const char *prom_label; // Prometheus/summary "quantile" label, e.g. "0.5"
};
static constexpr std::array<QuantileSpec, 4> QUANTILES{{
    {0.50, "p50", "0.5"},
    {0.90, "p90", "0.9"},
    {0.95, "p95", "0.95"},
    {0.99, "p99", "0.99"},
}};

// The first read of a kll sketch after an update or a merge into it sorts its newest values in place and
// builds a sorted view of them, even in a const read (get_quantile, get_PMF, get_CDF). Readers that hold a
// bucket's lock shared can run at once, so Histogram and Quantile hold their _read_mutex for each such
// read, and a merge holds the other metric's _read_mutex while it reads that metric. get_quantiles takes
// no lock: its caller holds the metric's _read_mutex, or has the metric to itself.
template <typename T>
static inline std::vector<T> get_quantiles(const datasketches::kll_sketch<T> &quantile)
{
    std::vector<T> quantiles;
    quantiles.reserve(QUANTILES.size());
    for (const auto &q : QUANTILES) {
        quantiles.push_back(quantile.get_quantile(q.rank));
    }
    return quantiles;
}

class Metric
{
public:
    typedef visor::LabelMap LabelMap;

    enum class Aggregate {
        DEFAULT,
        SUM
    };

protected:
    std::vector<std::string> _name;
    std::string _desc;
    std::string _schema_key;

    void _check_names()
    {
        for (const auto &name : _name) {
            if (!std::regex_match(name, std::regex(LABEL_REGEX))) {
                throw std::runtime_error("invalid metric name: " + name);
            }
        }
        if (!std::regex_match(_schema_key, std::regex(LABEL_REGEX))) {
            throw std::runtime_error("invalid schema name: " + _schema_key);
        }
    }

public:
    inline static const std::string LABEL_REGEX = "[a-zA-Z_][a-zA-Z0-9_]*";

    Metric(std::string schema_key, std::initializer_list<std::string> names, std::string desc)
        : _name(names)
        , _desc(std::move(desc))
        , _schema_key(schema_key)
    {
        _check_names();
    }

    virtual ~Metric() = default;

    virtual void set_info(std::string schema_key, std::initializer_list<std::string> names, const std::string &desc)
    {
        _name.clear();
        _name = names;
        _desc = desc;
        _schema_key = schema_key;
        _check_names();
    }

    static void add_static_label(const std::string &label, const std::string &value)
    {
        prometheus_static_labels_mutable().emplace(label, value);
    }

    static void reset_static_labels()
    {
        prometheus_static_labels_mutable().clear();
    }

    void name_json_assign(json &j, const json &val) const;
    void name_json_assign(json &j, std::initializer_list<std::string> add_names, const json &val) const;

    [[nodiscard]] std::string base_name_snake() const;

    virtual void to_json(json &j) const = 0;
    virtual void to_prometheus(PrometheusSerializer &ser, LabelMap add_labels = {}) const = 0;
    virtual void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, LabelMap add_labels = {}) const = 0;
};

/**
 * A Counter metric class which knows how to render its output
 * NOTE: intentionally _not_ thread safe; it should be protected by a mutex
 */
class Counter final : public Metric
{
    uint64_t _value = 0;

public:
    Counter(std::string schema_key, std::initializer_list<std::string> names, std::string desc)
        : Metric(schema_key, names, std::move(desc))
    {
    }

    Counter &operator++()
    {
        ++_value;
        return *this;
    }

    [[nodiscard]] uint64_t value() const
    {
        return _value;
    }

    void operator+=(uint64_t i)
    {
        _value += i;
    }

    void operator+=(const Counter &other)
    {
        _value += other._value;
    }

    void clear()
    {
        _value = 0;
    }

    // Metric
    void to_json(json &j) const override;
    void to_prometheus(PrometheusSerializer &ser, Metric::LabelMap add_labels = {}) const override;
    void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, LabelMap add_labels = {}) const override;
};

/**
 * A Histogram metric class which knows how to render its output into buckets
 *
 * NOTE: updates and merges into it are _not_ thread safe; they should hold a mutex exclusively.
 * Reads of its sketch, and merges that read it, may run at once: each holds _read_mutex. get_n, get_min
 * and get_max read nothing that a read changes.
 */
template <typename T>
class Histogram final : public Metric
{
    // calculated at compile time
    static constexpr std::pair<std::array<T, HIST_N_BUCKETS>, size_t> _get_boundaries()
    {
        std::array<T, HIST_N_BUCKETS> boundaries{};
        size_t index = 0;
        for (auto exponent = HIST_MIN_EXP; exponent < HIST_MAX_EXP; exponent++) {
            for (auto buckets = 0; buckets < HIST_LOG_BUCK; buckets++) {
                boundaries[index++] = static_cast<T>((std::pow(10.0, static_cast<float>(buckets) / HIST_LOG_BUCK) * std::pow(10.0, exponent)));
            }
        }
        auto itr = std::unique(boundaries.begin(), boundaries.end());
        return {boundaries, std::distance(boundaries.begin(), itr)};
    }
    datasketches::kll_sketch<T> _sketch;
    mutable std::mutex _read_mutex;

public:
    Histogram(std::string schema_key, std::initializer_list<std::string> names, std::string desc)
        : Metric(schema_key, names, std::move(desc))
    {
    }

    void update(const T &value)
    {
        _sketch.update(value);
    }

    void update(T &&value)
    {
        _sketch.update(value);
    }

    void merge(const Histogram &other)
    {
        std::lock_guard lock(other._read_mutex);
        _sketch.merge(other._sketch);
    }

    auto get_n() const
    {
        return _sketch.get_n();
    }

    auto get_min() const
    {
        return _sketch.get_min_item();
    }

    auto get_max() const
    {
        return _sketch.get_max_item();
    }

    // Metric
    void to_json(json &j) const override
    {
        std::lock_guard lock(_read_mutex);
        if (_sketch.is_empty()) {
            return;
        }
        auto bins_pmf = _get_boundaries();
        auto histogram_pmf = _sketch.get_PMF(bins_pmf.first.data(), bins_pmf.second);
        std::vector<T> bins;
        for (size_t i = 0; i < bins_pmf.second; ++i) {
            if (histogram_pmf[i] != 0.0) {
                bins.push_back(bins_pmf.first[i]);
            }
        }
        auto histogram = _sketch.get_CDF(bins.data(), bins.size());
        for (std::size_t i = 0; i < bins.size(); ++i) {
            name_json_assign(j, {"buckets", std::to_string(bins[i])}, histogram[i] * _sketch.get_n());
        }
        name_json_assign(j, {"buckets", "+Inf"}, histogram[bins.size()] * _sketch.get_n());
    }

    void to_prometheus(PrometheusSerializer &ser, Metric::LabelMap add_labels = {}) const override
    {
        std::lock_guard lock(_read_mutex);
        if (_sketch.is_empty()) {
            return;
        }
        auto bins_pmf = _get_boundaries();
        auto histogram_pmf = _sketch.get_PMF(bins_pmf.first.data(), bins_pmf.second);
        std::vector<T> bins;
        for (size_t i = 0; i < bins_pmf.second; ++i) {
            if (histogram_pmf[i] != 0.0) {
                bins.push_back(bins_pmf.first[i]);
            }
        }
        auto histogram = _sketch.get_CDF(bins.data(), bins.size());
        const auto base = base_name_snake();
        for (std::size_t i = 0; i < bins.size(); ++i) {
            LabelMap le(add_labels);
            le["le"] = std::to_string(bins[i]);
            ser.write(base, PrometheusSerializer::Type::Histogram, _desc, {"bucket"}, le, histogram[i] * _sketch.get_n());
        }
        LabelMap le(add_labels);
        le["le"] = "+Inf";
        ser.write(base, PrometheusSerializer::Type::Histogram, _desc, {"bucket"}, le, histogram[bins.size()] * _sketch.get_n());
        ser.write(base, PrometheusSerializer::Type::Histogram, _desc, {"count"}, add_labels, _sketch.get_n());
    }

    void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, LabelMap add_labels = {}) const override
    {
        std::lock_guard lock(_read_mutex);
        if (_sketch.is_empty()) {
            return;
        }
        auto bins_pmf = _get_boundaries();
        auto histogram_pmf = _sketch.get_PMF(bins_pmf.first.data(), bins_pmf.second);
        std::vector<T> bins;
        for (size_t i = 0; i < bins_pmf.second; ++i) {
            if (histogram_pmf[i] != 0.0) {
                bins.push_back(bins_pmf.first[i]);
            }
        }
        auto histogram = _sketch.get_CDF(bins.data(), bins.size());

        auto metric = scope.add_metrics();
        metric->set_name(base_name_snake());
        metric->set_description(_desc);
        auto m_hist = metric->mutable_histogram();
        m_hist->set_aggregation_temporality(metrics::v1::AggregationTemporality::AGGREGATION_TEMPORALITY_CUMULATIVE);
        auto hist_data_point = m_hist->add_data_points();
        hist_data_point->set_start_time_unix_nano(timespec_to_uint64(start));
        hist_data_point->set_time_unix_nano(timespec_to_uint64(end));

        for (std::size_t i = 0; i < bins.size(); ++i) {
            hist_data_point->add_explicit_bounds(bins[i]);
            hist_data_point->add_bucket_counts(static_cast<uint64_t>(histogram[i]) * _sketch.get_n());
        }
        hist_data_point->set_count(_sketch.get_n());

        add_label_attributes(hist_data_point, add_labels);
    }
};

/**
 * A Quantile metric class which knows how to render its output into p50, p90, p95, p99
 *
 * NOTE: updates and merges into it are _not_ thread safe; they should hold a mutex exclusively.
 * Reads of its sketch, and merges that read it, may run at once: each holds _read_mutex. get_n, get_min
 * and get_max read nothing that a read changes.
 */
template <typename T>
class Quantile final : public Metric
{
    datasketches::kll_sketch<T> _quantile;
    std::vector<T> _quantiles_sum;
    mutable std::mutex _read_mutex;

public:
    Quantile(std::string schema_key, std::initializer_list<std::string> names, std::string desc)
        : Metric(schema_key, names, std::move(desc))
    {
    }

    void update(const T &value)
    {
        _quantile.update(value);
    }

    void update(T &&value)
    {
        _quantile.update(value);
    }

    void merge(const Quantile &other, Aggregate agg_operator)
    {
        std::lock_guard lock(other._read_mutex);
        if (agg_operator == Aggregate::SUM && !_quantile.is_empty()) {
            if (other._quantile.is_empty()) {
                return;
            }
            auto other_quantiles = get_quantiles(other._quantile);
            if (_quantiles_sum.empty()) {
                _quantiles_sum = get_quantiles(_quantile);
            }
            for (size_t i = 0; i < QUANTILES.size(); i++) {
                _quantiles_sum[i] += other_quantiles[i];
            }
        } else {
            _quantile.merge(other._quantile);
        }
    }

    auto get_n() const
    {
        return _quantile.get_n();
    }

    auto get_quantile(double p) const
    {
        std::lock_guard lock(_read_mutex);
        return _quantile.get_quantile(p);
    }

    auto get_min() const
    {
        return _quantile.get_min_item();
    }

    auto get_max() const
    {
        return _quantile.get_max_item();
    }

    // Metric
    void to_json(json &j) const override
    {
        std::lock_guard lock(_read_mutex);
        if (_quantile.is_empty()) {
            return;
        }

        std::vector<T> quantiles;
        if (_quantiles_sum.empty()) {
            quantiles = get_quantiles(_quantile);
        } else {
            quantiles = _quantiles_sum;
        }

        if (quantiles.size()) {
            for (size_t i = 0; i < QUANTILES.size(); i++) {
                name_json_assign(j, {QUANTILES[i].json_key}, quantiles[i]);
            }
        }
    }

    void to_prometheus(PrometheusSerializer &ser, Metric::LabelMap add_labels = {}) const override
    {
        std::lock_guard lock(_read_mutex);
        if (_quantile.is_empty()) {
            return;
        }

        std::vector<T> quantiles;
        if (_quantiles_sum.empty()) {
            quantiles = get_quantiles(_quantile);
        } else {
            quantiles = _quantiles_sum;
        }

        if (quantiles.size()) {
            const auto base = base_name_snake();
            for (size_t i = 0; i < QUANTILES.size(); i++) {
                LabelMap l(add_labels);
                l["quantile"] = QUANTILES[i].prom_label;
                ser.write(base, PrometheusSerializer::Type::Summary, _desc, {}, l, quantiles[i]);
            }
            ser.write(base, PrometheusSerializer::Type::Summary, _desc, {"sum"}, add_labels, _quantile.get_max_item());
            ser.write(base, PrometheusSerializer::Type::Summary, _desc, {"count"}, add_labels, _quantile.get_n());
        }
    }

    void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, LabelMap add_labels = {}) const override
    {
        std::lock_guard lock(_read_mutex);
        if (_quantile.is_empty()) {
            return;
        }

        std::vector<T> quantiles;
        if (_quantiles_sum.empty()) {
            quantiles = get_quantiles(_quantile);
        } else {
            quantiles = _quantiles_sum;
        }

        auto metric = scope.add_metrics();
        metric->set_name(base_name_snake());
        metric->set_description(_desc);
        auto summary_data_point = metric->mutable_summary()->add_data_points();
        summary_data_point->set_start_time_unix_nano(timespec_to_uint64(start));
        summary_data_point->set_time_unix_nano(timespec_to_uint64(end));
        for (size_t i = 0; i < QUANTILES.size(); i++) {
            auto quantile = summary_data_point->add_quantile_values();
            quantile->set_quantile(QUANTILES[i].rank);
            quantile->set_value(quantiles[i]);
        }
        add_label_attributes(summary_data_point, add_labels);
    }
};

/**
 * A Frequent Item metric class which knows how to render its output into a table of top N
 *
 * NOTE: intentionally _not_ thread safe; it should be protected by a mutex
 */
template <typename T>
class TopN final : public Metric
{
    static constexpr uint64_t DEFAULT_PERCENTILE_THRESHOLD = 0;

public:
    //
    // https://datasketches.github.io/docs/Frequency/FrequentItemsErrorTable.html
    //
    // we need to size for stream length of (essentially) pps within MetricsMgr::PERIOD_SEC
    // at close to ~1 mil PPS (5.6E+07 per 60s) we can hit being off by ~24000 at max map size of 8192
    // this number also affects memory usage, by limiting the number of objects tracked
    // e.g. up to MAX_FI_MAP_SIZE strings (ints, etc) may be stored per sketch
    // note that the actual storage space for the strings is on the heap and not counted here, though.
    const uint8_t START_FI_MAP_SIZE = 7; // 2^7 = 128
    const uint8_t MAX_FI_MAP_SIZE = 13;  // 2^13 = 8192

private:
    datasketches::frequent_items_sketch<T> _fi;
    size_t _top_count = 10;
    std::string _item_key;
    double _percentile_threshold = 0.0;

    uint64_t _get_threshold(const std::vector<typename datasketches::frequent_items_sketch<T>::row> &items) const
    {
        datasketches::kll_sketch<uint64_t> quantile;
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            quantile.update(items[i].get_estimate());
        }
        if (quantile.is_empty()) {
            return 0;
        }
        return quantile.get_quantile(_percentile_threshold);
    }

    void _set_opentelemetry_data(opentelemetry::proto::metrics::v1::NumberDataPoint *data_point, uint64_t start, uint64_t end, const Metric::LabelMap &l, uint64_t value) const
    {
        data_point->set_as_int(value);
        data_point->set_start_time_unix_nano(start);
        data_point->set_time_unix_nano(end);
        add_label_attributes(data_point, l);
    }

public:
    TopN(std::string schema_key, std::string item_key, std::initializer_list<std::string> names, std::string desc)
        : Metric(schema_key, names, std::move(desc))
        , _fi(MAX_FI_MAP_SIZE, START_FI_MAP_SIZE)
        , _item_key(item_key)
    {
    }

    void update(const T &value, uint64_t weight = 1)
    {
        _fi.update(value, weight);
    }

    void update(T &&value, uint64_t weight = 1)
    {
        _fi.update(value, weight);
    }

    void merge(const TopN &other)
    {
        _fi.merge(other._fi);
    }

    void set_settings(const size_t top_count, uint64_t percentile_threshold)
    {
        _top_count = top_count;
        _percentile_threshold = static_cast<double>(percentile_threshold) / 100;
        if (_percentile_threshold > 1.0) {
            throw std::runtime_error("threshold must be between 0 and 100 but has value " + std::to_string(_percentile_threshold));
        }
    }

    size_t topn_count() const
    {
        return _top_count;
    }

    double percentile_threshold() const
    {
        return _percentile_threshold;
    }

    /**
     * to_json which takes a formater to format the "name"
     * @param j json object
     * @param formatter std::function which takes a T as input (the type store it in top table) it needs to return a std::string
     */
    void to_json(json &j, std::function<std::string(const T &)> formatter) const
    {
        auto section = json::array();
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        auto threshold = _get_threshold(items);
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                section[i]["name"] = formatter(items[i].get_item());
                section[i]["estimate"] = items[i].get_estimate();
            } else {
                break;
            }
        }
        name_json_assign(j, section);
    }

    void to_json(json &j, std::function<void(json &, const std::string &, const T &)> formatter) const
    {
        auto section = json::array();
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        auto threshold = _get_threshold(items);
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                formatter(section[i], "name", items[i].get_item());
                section[i]["estimate"] = items[i].get_estimate();
            } else {
                break;
            }
        }
        name_json_assign(j, section);
    }

    void to_prometheus(PrometheusSerializer &ser, Metric::LabelMap add_labels, std::function<std::string(const T &)> formatter) const
    {
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        if (!std::min(_top_count, items.size())) {
            return;
        }
        LabelMap l(add_labels);
        auto threshold = _get_threshold(items);
        const auto base = base_name_snake();
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                l[_item_key] = formatter(items[i].get_item());
                ser.write(base, PrometheusSerializer::Type::Gauge, _desc, {}, l, items[i].get_estimate());
            } else {
                break;
            }
        }
    }

    void to_prometheus(PrometheusSerializer &ser, Metric::LabelMap add_labels, std::function<void(LabelMap &, const std::string &, const T &)> formatter) const
    {
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        if (!std::min(_top_count, items.size())) {
            return;
        }
        auto threshold = _get_threshold(items);
        const auto base = base_name_snake();
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                // Fresh label map per item: the formatter may set keys conditionally (e.g. geo
                // lat/lon only when present), so a reused map would leak a prior item's keys.
                LabelMap l(add_labels);
                formatter(l, _item_key, items[i].get_item());
                ser.write(base, PrometheusSerializer::Type::Gauge, _desc, {}, l, items[i].get_estimate());
            } else {
                break;
            }
        }
    }

    // Metric
    void to_json(json &j) const override
    {
        auto section = json::array();
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        auto threshold = _get_threshold(items);
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                if constexpr (std::is_same_v<T, std::string>) {
                    section[i]["name"] = utf8_label_value(items[i].get_item());
                } else {
                    section[i]["name"] = items[i].get_item();
                }
                section[i]["estimate"] = items[i].get_estimate();
            } else {
                break;
            }
        }
        name_json_assign(j, section);
    }

    void to_prometheus(PrometheusSerializer &ser, Metric::LabelMap add_labels = {}) const override
    {
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        if (!std::min(_top_count, items.size())) {
            return;
        }
        LabelMap l(add_labels);
        auto threshold = _get_threshold(items);
        const auto base = base_name_snake();
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                std::stringstream name_text;
                name_text << items[i].get_item();
                l[_item_key] = name_text.str();
                ser.write(base, PrometheusSerializer::Type::Gauge, _desc, {}, l, items[i].get_estimate());
            } else {
                break;
            }
        }
    }

    void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, LabelMap add_labels = {}) const override
    {
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        if (!std::min(_top_count, items.size())) {
            return;
        }
        LabelMap l(add_labels);
        auto metric = scope.add_metrics();
        metric->set_name(base_name_snake());
        metric->set_description(_desc);
        auto threshold = _get_threshold(items);
        auto start_time = timespec_to_uint64(start);
        auto end_time = timespec_to_uint64(end);
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                std::stringstream name_text;
                name_text << items[i].get_item();
                l[_item_key] = name_text.str();
                if (!l[_item_key].empty()) {
                    _set_opentelemetry_data(metric->mutable_gauge()->add_data_points(), start_time, end_time, l, items[i].get_estimate());
                }
            } else {
                break;
            }
        }
    }

    void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, Metric::LabelMap add_labels, std::function<std::string(const T &)> formatter) const
    {
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        if (!std::min(_top_count, items.size())) {
            return;
        }
        LabelMap l(add_labels);
        auto metric = scope.add_metrics();
        metric->set_name(base_name_snake());
        metric->set_description(_desc);
        auto threshold = _get_threshold(items);
        auto start_time = timespec_to_uint64(start);
        auto end_time = timespec_to_uint64(end);
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                l[_item_key] = formatter(items[i].get_item());
                if (!l[_item_key].empty()) {
                    _set_opentelemetry_data(metric->mutable_gauge()->add_data_points(), start_time, end_time, l, items[i].get_estimate());
                }
            } else {
                break;
            }
        }
    }

    void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, Metric::LabelMap add_labels, std::function<void(LabelMap &, const std::string &, const T &)> formatter) const
    {
        auto items = _fi.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
        if (!std::min(_top_count, items.size())) {
            return;
        }
        LabelMap l(add_labels);
        auto metric = scope.add_metrics();
        metric->set_name(base_name_snake());
        metric->set_description(_desc);
        auto threshold = _get_threshold(items);
        auto start_time = timespec_to_uint64(start);
        auto end_time = timespec_to_uint64(end);
        for (uint64_t i = 0; i < std::min(_top_count, items.size()); i++) {
            if (items[i].get_estimate() >= threshold) {
                formatter(l, _item_key, items[i].get_item());
                if (!l[_item_key].empty()) {
                    _set_opentelemetry_data(metric->mutable_gauge()->add_data_points(), start_time, end_time, l, items[i].get_estimate());
                }
            } else {
                break;
            }
        }
    }
};

/**
 * A Cardinality metric class which knows how to render its output
 *
 * NOTE: intentionally _not_ thread safe; it should be protected by a mutex
 */
class Cardinality final : public Metric
{
    datasketches::cpc_sketch _set;

public:
    Cardinality(std::string schema_key, std::initializer_list<std::string> names, std::string desc)
        : Metric(schema_key, names, std::move(desc))
    {
    }

    template <typename T>
    void update(const T &value)
    {
        _set.update(value);
    }

    template <typename T>
    void update(T &&value)
    {
        _set.update(value);
    }

    void update(const void *value, int size)
    {
        _set.update(value, size);
    }

    void merge(const Cardinality &other);

    // Metric
    void to_json(json &j) const override;
    void to_prometheus(PrometheusSerializer &ser, Metric::LabelMap add_labels = {}) const override;
    void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, LabelMap add_labels = {}) const override;
};

/**
 * Wraps a callback that another thread runs, such as a timer's, so that it does not run once cancel() has returned:
 * cancel() waits for a call in progress. A timer's own cancel only stops the calls that have not started, so a
 * callback that uses its owner could otherwise still be running when the owner is freed.
 */
class CallbackGuard
{
    struct State {
        std::mutex mutex;
        bool cancelled{false};
    };
    std::shared_ptr<State> _state = std::make_shared<State>();

public:
    template <typename F>
    auto wrap(F f) const
    {
        return [state = _state, f = std::move(f)]() mutable {
            std::lock_guard lock(state->mutex);
            if (!state->cancelled) {
                f();
            }
        };
    }

    // not from inside the callback: it waits for the callback to return
    void cancel()
    {
        std::lock_guard lock(_state->mutex);
        _state->cancelled = true;
    }
};

/**
 * A Rate metric class which knows how to render its output. Note that this is only useful for "live" rates,
 * that is, calculating rates in real time and not from pre recorded streams
 *
 * NOTE: this class _is_ thread safe, it _does not_ need an additional mutex
 */
class Rate final : public Metric
{
    std::atomic_uint64_t _counter;
    std::atomic_uint64_t _rate;
    mutable std::shared_mutex _sketch_mutex;
    Quantile<int_fast32_t> _quantile;

    std::shared_ptr<timer::interval_handle> _timer_handle;
    // the tick uses this rate, so cancel() waits for one in progress
    CallbackGuard _tick_guard;

    void _start_timer()
    {
        // all rates use a single static timer object which holds its own thread
        // the tick argument determines the granularity of job running and canceling
        static timer timer_thread{100ms};
        _timer_handle = timer_thread.set_interval(1s, _tick_guard.wrap([this] {
            _rate.store(_counter.exchange(0));
            // lock mutex for write
            std::unique_lock lock(_sketch_mutex);
            _quantile.update(_rate);
        }));
    }

public:
    Rate(std::string schema_key, std::initializer_list<std::string> names, std::string desc)
        : Metric(schema_key, names, desc)
        , _counter(0)
        , _rate(0)
        , _quantile(schema_key, names, std::move(desc))
    {
        _start_timer();
    }

    ~Rate()
    {
        cancel();
    }

    /**
     * stop rate collection, ie. expect no more counter updates.
     * does not affect the quantiles - in effect, it makes the rate read only
     */
    void cancel()
    {
        _timer_handle->cancel();
        _tick_guard.cancel();
        std::unique_lock w_lock(_sketch_mutex);
        _rate.store(0, std::memory_order_relaxed);
        _counter.store(0, std::memory_order_relaxed);
    }

    Rate &operator++()
    {
        _counter.fetch_add(1, std::memory_order_relaxed);
        return *this;
    }

    void operator+=(uint64_t i)
    {
        _counter.fetch_add(i, std::memory_order_relaxed);
    }

    uint64_t rate() const
    {
        return _rate.load(std::memory_order_relaxed);
    }

    void merge(const Rate &other, Aggregate agg_operator)
    {
        std::shared_lock r_lock(other._sketch_mutex);
        std::unique_lock w_lock(_sketch_mutex);
        _quantile.merge(other._quantile, agg_operator);
        // the live rate is simply copied if non zero
        if (other._rate != 0) {
            _rate.store(other._rate, std::memory_order_relaxed);
        }
    }

    void to_json(json &j, bool include_live) const;

    void set_info(std::string schema_key, std::initializer_list<std::string> names, const std::string &desc) override
    {
        _name.clear();
        _name = names;
        _desc = desc;
        _schema_key = schema_key;
        _check_names();
        _quantile.set_info(schema_key, names, desc);
    }

    // Metric
    void to_json(json &j) const override;

    void to_prometheus(PrometheusSerializer &ser, Metric::LabelMap add_labels = {}) const override;
    void to_opentelemetry(metrics::v1::ScopeMetrics &scope, timespec &start, timespec &end, LabelMap add_labels = {}) const override;
};
}