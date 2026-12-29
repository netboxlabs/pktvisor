## How to Contribute
At NetBox Labs, it makes us very happy to get pull requests, and we appreciate the time
and effort it takes to put one together. Below are a few guidelines that can
help get your pull request approved and merged quickly and easily.

It's important to note that the guidelines are recommendations, not
requirements. You may submit a pull request that does not adhere to the
guidelines, but ideation and development may take longer or be more involved.

* Avoid getting nitpicked for basic formatting. Match the style of any given
  file as best you can - tabs or spaces as appropriate, curly bracket
  placement, indentation style, line length, etc. If there are any linters
  mentioned in docs or Makefile, please run them.

* Avoid changes that have any possibility of breaking existing uses. Some of
  these codebases have many of users, doing creative things with them. Breaking
  changes can cause significant challenges for other users. It's important to
  note that some projects are dependencies of other projects, and changes may
  require cross-code base coordination. It can be challenging to identify if a
  small change will have large ramifications, so we mainly ask that you keep
  this in mind when writing or modifying code. Do your best to preserve
  interfaces, and understand that NS1 may need to reject pull requests if they
  would jeopardize platform stability or place an undue burden on other users.

* If there are unit and/or integration tests, keeping the test suites passing
  is a must before we can merge. And nice tests around the changes will
  definitely help get a patch merged quickly.

* Ensure that any documentation that is part of the project is updated as part
  of the pull request. This helps to expedite the merge process.

* Be considerate when introducing new dependencies to a project. If a new
  dependency is necessary, try to choose a well-known project, and to pin the
  version as specifically as possible.

## Checks on a pull request

Every pull request to `develop` runs the checks below. None of these
workflows has a path filter, so each check reports on every pull request,
whatever files it changes. Keep it that way when you edit them.

### Build and test

| Check | Workflow | What it does |
|-------|----------|--------------|
| `unit-tests-linux` | Build-develop | Release build on Ubuntu, then the unit tests (`ctest`). |
| `unit-tests-mac` | Build-develop | Release build on macOS, then the unit tests. |
| `build-win64` | Build-develop | Release build on Windows. It does not run the tests. |
| `build-cli-win64` | Build-develop | Builds `pktvisor-cli` for Windows and packages it with the `build-win64` binary. |
| `code-coverage` | Debug Builds | Debug build with coverage, the unit tests, and a coverage report on the pull request. |
| `pktvisor (…)` | Cross Compilation | Static `pktvisord` builds for x86_64 and aarch64. |
| `pktvisor-cli (…)` | Cross Compilation | Builds `pktvisor-cli` for macOS x86_64, Linux arm and Linux arm64. Each of the five jobs builds all three, whatever its name says, and none builds Linux x86_64. |

The packaging jobs (`package`, `package-*`, `merge-*`, `alpine-*`, `build`
and `build-app-image-x64`) run only on pushes. On a pull request they show as
skipped.

### Security

| Check | Workflow | What it does |
|-------|----------|--------------|
| `Analyze (cpp)` | CodeQL | Scans the C/C++ code with CodeQL, without building it. |
| `Analyze (go)` | CodeQL (Go) | Scans the Go code with CodeQL. |
| `CodeQL` | (code scanning) | Posted by GitHub once the analyses are uploaded. It lists the alerts the pull request adds. |
| `Dependency Review` | Dependency Review | Looks for known vulnerabilities in the dependencies the pull request adds or changes. |
| `License Review` | Dependency Review | Lists in its job summary the dependencies the pull request adds under a licence outside the workflow's allow list. It reports only: a listed licence does not fail it. |

The CodeQL scans run the `security-extended` queries. A repository ruleset
then checks the code scanning results of each pull request. It flags the pull
request when:

* an analysis that `develop` has (C/C++ or Go) has not reported for the pull
  request yet; or
* CodeQL finds an alert with severity `error`, or a security alert of `high`
  or `critical` severity, and every line of the alert is in the pull
  request's diff.

Dependency review flags a dependency with a known vulnerability of `high` or
`critical` severity in runtime scope. It reads GitHub's dependency graph: the
Go modules and the GitHub Actions used here. It does not see the C/C++
packages that Conan installs.

### When a check fails

* **A build or test check.** Open the job's log from the pull request's Checks
  tab. Reproduce it locally with the steps in [Build](README.md#build), fix it
  and push. If the failure has nothing to do with your change (a runner or
  network error), re-run the job. If it keeps failing, say so in the pull
  request.
* **`code-coverage` on a pull request from a fork.** Its "Report coverage to
  PR" step fails, because the workflow cannot comment on a pull request from
  a fork. If the build and test steps before it passed, say so in the pull
  request.
* **An `Analyze (…)` job.** Re-run it. The code scanning results are not
  complete until every analysis has reported.
* **A CodeQL alert.** The `CodeQL` check names the rule, the file and the
  line. Fix the code and push; the next analysis closes the alert. If you
  think the alert is wrong, explain why in the pull request. Only a
  maintainer can dismiss an alert.
* **Dependency Review.** The job summary lists the package, the advisory and
  the first version that fixes it. A pull request from a branch in this
  repository also gets them as a comment; a pull request from a fork does
  not, so read the job summary. Upgrade to that version. If there is no fixed version, or the vulnerable
  code cannot be reached, explain it in the pull request and a maintainer
  will decide.

## Opening an issue

Below are a few guidelines for opening an issue on one of NS1's open-source
repositories. Adhering to these guidelines to the best of your ability will
help ensure that requests are resolved quickly and efficiently.

* **Be specific about the problem.** When describing your issue, it's helpful
  to include as many details as you can about the expected behavior versus
  what happened or is happening instead.
* **Be specific about your objective.** Help us understand exactly what you are
  trying to accomplish so that our developers have a clear understanding about
  the particular problem you are trying to solve. In other words, help us
  avoid the "[XY Problem](http://xyproblem.info)".
* **Indicate which products, software versions, and programming languages you
  are using.** In your request, indicate which NS1 product(s) you're using and,
  if relevant, which versions you are running. Also include any third-party
  software and versions that are relevant to the issue. If not obvious, include
  which programming language(s) you are using.
* **If possible, provide a reproducible example of the problem.** This allows
  us to better examine the issue and test solutions.
* **If possible, include stack/error traces.** Note: ensure there is no
  sensitive included in your stack/error traces.

## Closing an issue

* If an issue is closed by a commit, reference the relevant PR or commit when
  closing.
* If an issue is closed by NS1 for any reason, you should expect us to include
  a reason for it.
* If the fix does not work or is incomplete, you are welcome to re-open or
  recreate the issue. When doing so, it's important to be clear about why the
  previous fix was inadequate, to clarify the previous problem statement,
  and/or to modify the scope of the request. Please keep in mind that project
  status consideration or conflicting priorities may require us to close or
  defer work on the new or reopened issue. If that happens, feel free to reach
  out of support@netboxlabs.com for more information.

## Tags on issues

In some projects we may apply basic tags on some issues, for
organizational purposes. Note: we do not use tags to indicate timelines or
priorities.

Here are definitions for the most common tags we use:

* **BUG** - This tag confirms that the issue is a bug we intend to fix. The
  issue will remain open until it is resolved.
* **ENHANCEMENT** - This tag indicates that we have categorized the issue as a
  feature request. Depending on priorities and timelines, we may close issues
  with this tag and track them in our internal backlog instead.