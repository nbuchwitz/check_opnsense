<!-- omit in toc -->
# Contributing to check_opnsense

First off, thanks for taking the time to contribute! ❤️

All types of contributions are encouraged and valued. See the [Table of Contents](#table-of-contents) for different ways to help and details about how this project handles them. Please make sure to read the relevant section before making your contribution. It will make it a lot easier for us maintainers and smooth out the experience for all involved. The community looks forward to your contributions. 🎉

> And if you like the project, but just don't have time to contribute, that's fine. There are other easy ways to support the project and show your appreciation, which we would also be very happy about:
> - Star the project
> - Tweet about it
> - Refer this project in your project's readme
> - Mention the project at local meetups and tell your friends/colleagues

<!-- omit in toc -->
## Table of Contents

- [I Have a Question](#i-have-a-question)
- [I Want To Contribute](#i-want-to-contribute)
- [Reporting Bugs](#reporting-bugs)
- [Suggesting Enhancements](#suggesting-enhancements)
- [Your First Code Contribution](#your-first-code-contribution)
- [Adding a Check Mode](#adding-a-check-mode)
- [Improving The Documentation](#improving-the-documentation)
- [Styleguides](#styleguides)
- [Commit Messages](#commit-messages)
- [Code Style](#code-style)
- [Tests](#tests)
- [Join The Project Team](#join-the-project-team)



## I Have a Question

> If you want to ask a question, we assume that you have read the available [Documentation]().

Before you ask a question, it is best to search for existing [Issues](https://github.com/nbuchwitz/check_opnsense/issues) that might help you. In case you have found a suitable issue and still need clarification, you can write your question in this issue. It is also advisable to search the internet for answers first.

If you then still feel the need to ask a question and need clarification, we recommend the following:

- Open an [Issue](https://github.com/nbuchwitz/check_opnsense/issues/new).
- Provide as much context as you can about what you're running into.
- Provide project and platform versions (Python, os, icinga or other monitoring tool version etc), depending on what seems relevant.

We will then take care of the issue as soon as possible.

## I Want To Contribute

> ### Legal Notice <!-- omit in toc -->
> When contributing to this project, you must agree that you have authored 100% of the content, that you have the necessary rights to the content and that the content you contribute may be provided under the project license.

### Reporting Bugs

<!-- omit in toc -->
#### Before Submitting a Bug Report

A good bug report shouldn't leave others needing to chase you up for more information. Therefore, we ask you to investigate carefully, collect information and describe the issue in detail in your report. Please complete the following steps in advance to help us fix any potential bug as fast as possible.

- Make sure that you are using the latest version.
- Determine if your bug is really a bug and not an error on your side e.g. using incompatible environment components/versions (Make sure that you have read the [README](README.md).
- To see if other users have experienced (and potentially already solved) the same issue you are having, check if there is not already a bug report existing for your bug or error in the [bug tracker](https://github.com/nbuchwitz/check_opnsense/issues?q=label%3Abug).
- Also make sure to search the internet to see if users outside of the GitHub community have discussed the issue.
- Collect information about the bug:
- Stack trace (Traceback)
- OS, Platform and Version (*BSD,  Linux, x86, ARM)
- Version of the Python interpreter, icinga or monitoring tool version, depending on what seems relevant.
- Possibly your input and the output
- Can you reliably reproduce the issue? And can you also reproduce it with older versions?

<!-- omit in toc -->
#### How Do I Submit a Good Bug Report?

> You must never report security related issues, vulnerabilities or bugs including sensitive information to the issue tracker, or elsewhere in public. Instead sensitive bugs must be sent by email to <nb+checkopnsense@tipi-net.de>.

We use GitHub issues to track bugs and errors. If you run into an issue with the project:

- Open an [Issue](https://github.com/nbuchwitz/check_opnsense/issues/new). (Since we can't be sure at this point whether it is a bug or not, we ask you not to talk about a bug yet and not to label the issue.)
- Explain the behavior you would expect and the actual behavior.
- Please provide as much context as possible and describe the *reproduction steps* that someone else can follow to recreate the issue on their own. This usually includes your code. For good bug reports you should isolate the problem and create a reduced test case.
- Provide the information you collected in the previous section.

Once it's filed, We will label the issue accordingly and try to reproduce the issue with your provided steps. If there are no reproduction steps or no obvious way to reproduce the issue, we will ask you for additional details.

### Suggesting Enhancements

This section guides you through submitting an enhancement suggestion for check_opnsense, **including completely new features and minor improvements to existing functionality**. Following these guidelines will help maintainers and the community to understand your suggestion and find related suggestions.

<!-- omit in toc -->
#### Before Submitting an Enhancement

- Make sure that you are using the latest version.
- Read the [documentation]() carefully and find out if the functionality is already covered, maybe by an individual configuration.
- Perform a [search](https://github.com/nbuchwitz/check_opnsense/issues) to see if the enhancement has already been suggested. If it has, add a comment to the existing issue instead of opening a new one.
- Find out whether your idea fits with the scope and aims of the project. It's up to you to make a strong case to convince the project's developers of the merits of this feature. Keep in mind that we want features that will be useful to the majority of our users and not just a small subset. If you're just targeting a minority of users, consider writing an add-on/plugin library.

<!-- omit in toc -->
#### How Do I Submit a Good Enhancement Suggestion?

Enhancement suggestions are tracked as [GitHub issues](https://github.com/nbuchwitz/check_opnsense/issues).

- Use a **clear and descriptive title** for the issue to identify the suggestion.
- Provide a **step-by-step description of the suggested enhancement** in as many details as possible.
- **Describe the current behavior** and **explain which behavior you expected to see instead** and why. At this point you can also tell which alternatives do not work for you.
- **Explain why this enhancement would be useful** to most check_opnsense users. You may also want to point out the other projects that solved it better and which could serve as inspiration.

### Your First Code Contribution
1. Fork the repository and create a feature branch (eg. `git checkout -b my-feature`)
2. Make the changes in the code base. If you are adding a check, see [Adding a Check Mode](#adding-a-check-mode)
3. Add or update the [tests](#tests) covering your change, and update the README if needed
4. Commit the changes. Keep in mind to break functionality into logical chunks, represented by one commit each. Also don't forget about the [format of the commit message](#commit-messages) and the [Developer Certificate of Origin (DCO)](https://wiki.linuxfoundation.org/dco)
5. Push your feature branch to your fork and open merge request

### Adding a Check Mode

A check mode is a subclass of `CheckOPNsense`. Give it a name and an endpoint and implement `run()`,
which gets the parsed response and decides what to report. The class registers itself, so there is
no mode list to keep in sync:

```python
class GatewayCheck(CheckOPNsense):
    """Check gateway status."""

    name = "gateways"
    endpoint = "routes/gateway/status"
    privilege = "System: Gateways"
    items = "gateways"
    data_error = "No gateway data received."

    def run(self, data: Dict) -> None:
        """Evaluate the gateway status response."""
        for gateway in data["items"]:
            if self.filtered(gateway["name"]):
                continue

            state = CheckState.OK if gateway["status"] == "none" else CheckState.CRITICAL
            self.add(state, f"{gateway['name']} is {gateway['status_translated']}")

        self.check_message = f"{self.num_items} gateway(s) checked"
```

These come from the base class:

| Name | What it is for |
|---|---|
| `endpoint`, `method` | what to fetch and how, the result is passed to `run()` |
| `privilege` | the privilege the endpoint needs, as named in the user manager |
| `defaults` | default `(warning, critical)`. Without it the mode rejects `-w` and `-c` |
| `lower` | `True` to alert on low values |
| `items` | what the mode looks at. Finding none is UNKNOWN |
| `data_error` | the message to report when the response cannot be read |
| `self.add(state, detail)` | record one item and raise the overall result to match |
| `self.raise_result(state)` | raise the overall result without an item |
| `self.counts`, `self.num_items` | how many items ended up in each state |
| `self.filtered(*names)` | whether `--filter`, `--filter-regex` or `--include` skips an item. All names are matched, `-v` shows the first one |
| `self.evaluate(value)` | compare a value with the thresholds |
| `self.add_perfdata(label, value, unit, thresholds=True)` | add a value to the performance data |
| `self.check_message` | the summary line |

A mode must not report OK when it could not read its data. You do not have to handle that yourself,
just let the error out of `run()`: anything listed in `DATA_ERRORS` comes back as UNKNOWN with your
`data_error` message. An empty response counts as unreadable too, otherwise a mode that got no items
at all ends up looking like one that found nothing wrong. Set `items` as well,
then a mode without any items is UNKNOWN.

A few more things worth doing:

* keep the class next to the others, since the order they are defined in is the order `--mode` lists
  them
* call `self.filtered()` on anything somebody might want to skip
* emit perfdata, or the values cannot be graphed
* look up the possible values in the
  [source of the API](https://github.com/opnsense/core/tree/master/src/opnsense/mvc/app/controllers/OPNsense)
* add a response to `tests/api_responses.py`, plus tests for the good case, the alerting case and a
  broken response
* add the mode to the tables in the README, with an example of its output

## Styleguides
### Commit Messages

The project commit messages are usually written according to the [conventional commit](https://www.conventionalcommits.org/en/v1.0.0/) format.

### Code Style

The Python source code files are formatted with [black](https://github.com/psf/black) and linted
with [ruff](https://github.com/astral-sh/ruff), both configured in `pyproject.toml`. CI runs them on
every push and pull request, so running them yourself first saves a round trip:

```shell
python -m pip install black ruff pytest
black --check .
ruff check .
```

### Tests

The tests use recorded API responses, so you do not need a firewall to run them:

```shell
pytest
```

Please cover what you change. For most cases the `run_check` fixture is enough: it hands a mode a
canned response and gives back the exit state and the output. The responses themselves are built in
`tests/api_responses.py`.

<!-- omit in toc -->
## Attribution
This guide is based on the **contributing-gen**. [Make your own](https://github.com/bttger/contributing-gen)!
