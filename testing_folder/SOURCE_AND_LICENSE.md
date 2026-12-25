# Pinned Chatwoot source and license

- Upstream: https://github.com/chatwoot/chatwoot
- Tag: `v4.21.0`
- Tag commit: `355a27017c9867e0dc1a2c8f1950d3cac851db0a`
- Archive: `https://codeload.github.com/chatwoot/chatwoot/tar.gz/refs/tags/v4.21.0`
- Archive SHA-256: `6b81ddc5254e9d164b510748a66dafc8de4690d4f47f029667584e4dc90ecb41`
- Local source: `testing_folder/chatwoot/`; archive extraction used `--strip-components=1` and excluded `enterprise/`.

The included `chatwoot/LICENSE` states that source outside `enterprise/` and separately licensed third-party components is MIT Expat licensed. The MIT notice and copyright must accompany copies or substantial portions. `enterprise/` uses a separate proprietary license and is intentionally absent. Preserve individual third-party notices and licenses in the included tree when redistributing it. Check binary/assets and any newly added dependencies before publishing a combined release. This source is for local integration testing; Tenint does not copy Chatwoot code into its executables.

Upstream license: https://github.com/chatwoot/chatwoot/blob/v4.21.0/LICENSE

Upstream enterprise terms: https://github.com/chatwoot/chatwoot/blob/v4.21.0/enterprise/LICENSE
