# Changelog

## [0.4.0](https://github.com/vsevolodbazhan/narrowkey/compare/v0.3.0...v0.4.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* **cli:** redesign terminal screens, menus and help ([#10](https://github.com/vsevolodbazhan/narrowkey/issues/10))
* **cli:** status --task, status --request, grants, audit, lock, close, logout, resume, unlock, catalog and policy print a readable screen in a terminal. Add --json for JSON there. Piped output is still JSON. In a terminal, resume, unlock and catalog refresh wait for the decision.

### Features

* **cli:** redesign terminal screens, menus and help ([be8cac6](https://github.com/vsevolodbazhan/narrowkey/commit/be8cac6b1051eb03afaca84b7e36d48f58d04f9f))
* **cli:** redesign terminal screens, menus and help ([#10](https://github.com/vsevolodbazhan/narrowkey/issues/10)) ([de7e591](https://github.com/vsevolodbazhan/narrowkey/commit/de7e591f15ddd1f4868f7210623d1afd4cfc31e7))
* **setup:** let a new sign-in replace the profile Narrowkey holds ([3fce763](https://github.com/vsevolodbazhan/narrowkey/commit/3fce763d6dad766ea3ad73952f8400841e1e0a2d))


### Documentation

* describe the new terminal screens and json output ([05ffdeb](https://github.com/vsevolodbazhan/narrowkey/commit/05ffdebf778646a752435cd1b6fd98864dfd6809))

## [0.3.0](https://github.com/vsevolodbazhan/narrowkey/compare/v0.2.0...v0.3.0) (2026-12-22)


### Features

* **setup:** support AWS IAM Identity Center sign-in ([95884b3](https://github.com/vsevolodbazhan/narrowkey/commit/95884b38d9f0066fc75bd83aa9e05faa85bd7914))
* **setup:** support AWS IAM Identity Center sign-in ([#9](https://github.com/vsevolodbazhan/narrowkey/issues/9)) ([c9d58b3](https://github.com/vsevolodbazhan/narrowkey/commit/c9d58b3a9c990ffc731cf3ecf690d6575bb5ba46))


### Bug Fixes

* **setup:** clean up managed skills and saved access on uninstall ([#7](https://github.com/vsevolodbazhan/narrowkey/issues/7)) ([d29a66d](https://github.com/vsevolodbazhan/narrowkey/commit/d29a66de7d19bd8c422e493ae56b5616d38f9ba7))

## [0.2.0](https://github.com/vsevolodbazhan/narrowkey/compare/v0.1.0...v0.2.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* the v0.1 modules (narrowkey.broker, narrowkey.policy, narrowkey.aws and others) and docs/spec.md and docs/usage.md are removed. Docker launcher users must pin narrowkey==0.1.*.
* **policy:** policies with `review` decisions, a `reviewer` section, or `manual_fallback` are rewritten to `ask` on load, and new ones are rejected.
* **mcp:** a client that accepts forms without the user can approve requests.

### Features

* add v0.2 development preview broker ([3fa5562](https://github.com/vsevolodbazhan/narrowkey/commit/3fa5562a360aaa45c4c033f7768cf6aa336a1c36))
* **mcp:** approve with the client's accept button instead of a decision field ([5e25add](https://github.com/vsevolodbazhan/narrowkey/commit/5e25adde0af9e017f243bfd66ef8edb614f8b92e))
* **policy:** allow requests in any region and reword the move prompt ([768fd05](https://github.com/vsevolodbazhan/narrowkey/commit/768fd0511487cad9c013d695a0ca97304547a660))
* **policy:** approve low-risk access automatically inside approved tasks ([21fe1e4](https://github.com/vsevolodbazhan/narrowkey/commit/21fe1e42e7deb57d9d490c0bfbf869f860d2d29c))
* **policy:** let a task allow one-level folder listings at any depth ([d170332](https://github.com/vsevolodbazhan/narrowkey/commit/d1703327a4775527387b085df46eb5ba8c4cedd2))
* **policy:** list one folder level, grant the whole task and report every error ([322e229](https://github.com/vsevolodbazhan/narrowkey/commit/322e229f3b5d0e75b73aab5485d604c971689e1c))
* **policy:** remove the AI reviewer and the low-risk mode ([ddb79a0](https://github.com/vsevolodbazhan/narrowkey/commit/ddb79a012d61420986b6ef8ffa3bb07fe73477b1))
* **reviewer:** support OpenRouter decisions models and show why a review failed ([50660ce](https://github.com/vsevolodbazhan/narrowkey/commit/50660ced21a949c2c42222dbdd30aa097c753bd5))
* **setup:** find every Claude Code and Codex config folder ([950142c](https://github.com/vsevolodbazhan/narrowkey/commit/950142c21c9615ac2003d293356f77edff66b3db))
* **setup:** move the AWS profile into Narrowkey and explain request errors ([92f18db](https://github.com/vsevolodbazhan/narrowkey/commit/92f18db32c1784d1cd721a2a85c58b3ee2441ebd))
* **setup:** offer the OpenRouter key from the shell ([8ff79e1](https://github.com/vsevolodbazhan/narrowkey/commit/8ff79e12287e2c98309a645f07875e0e8e8f0375))
* **setup:** run setup in one terminal and approve inside connected clients ([1873323](https://github.com/vsevolodbazhan/narrowkey/commit/1873323977ddfd4cdcb3fd501050d98fbffa30f9))


### Bug Fixes

* **mcp:** give agents the exec command for each grant instead of a profile name ([7834658](https://github.com/vsevolodbazhan/narrowkey/commit/7834658bf50181e71a96d31cc5e0287b876857a0))
* **mcp:** show the actions and the pending permission in a folded access form ([00db501](https://github.com/vsevolodbazhan/narrowkey/commit/00db50131b86f6ab5367f598c222a6d213250fac))
* **setup:** ask for a missing reviewer key after the change menu ([d1077c9](https://github.com/vsevolodbazhan/narrowkey/commit/d1077c9a0c042d47cc9f2be6cd5aed43d7de8408))
* **setup:** ask for the reviewer key once per run ([503c338](https://github.com/vsevolodbazhan/narrowkey/commit/503c33884021f0b751518a351b031564410bffcc))
* **setup:** choose another profile when the saved one is gone ([97ec6b4](https://github.com/vsevolodbazhan/narrowkey/commit/97ec6b4c92556d1b10d600796e7c58d0e04b8507))
* **setup:** fix issues found by running setup in a real terminal ([801f583](https://github.com/vsevolodbazhan/narrowkey/commit/801f5837c0e85a4031a8a2c34319395522ef76a7))
* **setup:** keep aws login inside setup and survive a stale default profile ([c84c3c3](https://github.com/vsevolodbazhan/narrowkey/commit/c84c3c377b9eb5181bad9bb40783fccc1ed71ef1))
* **setup:** keep type-ahead in menus and clean up on uninstall ([d5d8d46](https://github.com/vsevolodbazhan/narrowkey/commit/d5d8d46e74e460ab26e6e6d37edd7370b97c0a2a))
* **setup:** let a rerun skip the missing reviewer key ([626c4aa](https://github.com/vsevolodbazhan/narrowkey/commit/626c4aacafeb9989658d59ceb12ab89015227aa4))
* **setup:** list every selected agent before apply and indent the manual step ([bc6d737](https://github.com/vsevolodbazhan/narrowkey/commit/bc6d7373ccc226c4f736d4cbc8923cee2add78d4))
* **setup:** offer agent configs that are not connected yet ([e1c8443](https://github.com/vsevolodbazhan/narrowkey/commit/e1c84433005188a9a41dcde679c7467e904150b7))
* **setup:** offer new agent configs after choosing a replacement profile ([e6bbf2a](https://github.com/vsevolodbazhan/narrowkey/commit/e6bbf2a13238b435000d8ecd5e97109e68f7d457))
* **setup:** read integration records written by earlier builds ([bad5e7c](https://github.com/vsevolodbazhan/narrowkey/commit/bad5e7c8b93091b40c75c1ecb8cdbb3b50eb8b89))
* **setup:** remove integrations for agents cleared on a rerun ([c4be95f](https://github.com/vsevolodbazhan/narrowkey/commit/c4be95f88736921eb98268982c180f1f6d4dc121))
* **setup:** style warnings, accept Russian layout and configure OpenCode and Claude Desktop ([60f3763](https://github.com/vsevolodbazhan/narrowkey/commit/60f3763a1e913cdced75f3ab0e60092e934d4bbe))


### Documentation

* move limitations to a warning callout at top of readme ([4c1a41f](https://github.com/vsevolodbazhan/narrowkey/commit/4c1a41fe39aa324df25404246ca5e308ace3cc16))
* **skill:** tell agents to propose one task per goal and reuse it ([57c4ddb](https://github.com/vsevolodbazhan/narrowkey/commit/57c4ddbfb80966486e3d8e8299725ab08bcf646e))
* **spec:** replace owner recovery and code pairing with one-terminal setup ([dd375f1](https://github.com/vsevolodbazhan/narrowkey/commit/dd375f11b5c9528d8f0d780a6874010917b0e07e))
* update readme and docs for v0.2 ([324a001](https://github.com/vsevolodbazhan/narrowkey/commit/324a001f614ea95af1af0864bafdd2196a3e71eb))
* update readme and docs for v0.2 ([#6](https://github.com/vsevolodbazhan/narrowkey/issues/6)) ([26891ad](https://github.com/vsevolodbazhan/narrowkey/commit/26891ad683b2a09300a481f1800295745a8d0e57))


### Code Refactoring

* remove the v0.1 docker launcher code ([88dbd65](https://github.com/vsevolodbazhan/narrowkey/commit/88dbd65262cec8ffbdd5ada18d83cc6bdeb17ac1))

## 0.1.0 (2026-12-21)


### ⚠ BREAKING CHANGES

* **server:** remove read_object and list_prefix MCP tools and return stage-3 STS credentials directly from request_access
* **review:** the reviewer reads OPENROUTER_API_KEY instead of OPENAI_API_KEY, and reviewer_model is an OpenRouter model ID.
* policies with trail_profile, sts_management_events or s3_data_events no longer validate, and `narrowkey audit --reconcile` is gone.

### Features

* **audit:** make cloudtrail reconciliation optional ([974d94c](https://github.com/vsevolodbazhan/narrowkey/commit/974d94c2b5313234da52fd4cc47e865b4a8b2711))
* **audit:** record refused requests ([c3e9093](https://github.com/vsevolodbazhan/narrowkey/commit/c3e90933f455cc8d1cd8c4f1d4f01a5a9eaedb5a))
* broker task-scoped S3 access for sandboxed agents ([9dc532f](https://github.com/vsevolodbazhan/narrowkey/commit/9dc532f39b03d7ee477e1edfd2ce6b74dbd07ec3))
* **review:** route the reviewer through openrouter ([6b4bb52](https://github.com/vsevolodbazhan/narrowkey/commit/6b4bb5263d6c3aa9b88b755d2fdc9f6875d0e305))
* **sandbox:** let agents reach allowed model hosts through a proxy ([0ca4111](https://github.com/vsevolodbazhan/narrowkey/commit/0ca41118f898de0e5810629b9c596800cb4610ce))
* **server:** return scoped credentials directly instead of proxying s3 ([675da45](https://github.com/vsevolodbazhan/narrowkey/commit/675da455bc1eada389168e6f1fa025f9dbd0fa14))


### Bug Fixes

* **aws:** trust github's id-based oidc subject ([1e3cc0d](https://github.com/vsevolodbazhan/narrowkey/commit/1e3cc0db76e8a4f9e4af9aace7c3e104f20e0224))
* **review:** refuse broad and injected requests ([837a12c](https://github.com/vsevolodbazhan/narrowkey/commit/837a12c5baef3edc0eceac5887de663b65bec44d))


### Documentation

* add agent instructions for conventional commits ([42eda68](https://github.com/vsevolodbazhan/narrowkey/commit/42eda688d6a2a801f8e2a26960f59e2c9c61acf1))
* add mvp spec ([f18dc13](https://github.com/vsevolodbazhan/narrowkey/commit/f18dc137f945a78aeb585e717cffbcce47db1a12))
* defer real aws tests to ci ([45ea290](https://github.com/vsevolodbazhan/narrowkey/commit/45ea29002a0beeba6ff7510ff14f868abb5a35af))
* mark ai reviewer as optional in readme diagram ([53a1280](https://github.com/vsevolodbazhan/narrowkey/commit/53a12807e2ad9a2ab25eaddfd011e8910482c963))
* remove custom mermaid theme for dark mode readability ([91e1cdf](https://github.com/vsevolodbazhan/narrowkey/commit/91e1cdfebf52760b0b586a7718e772b1cdf36a7f))
* replace readme mermaid diagram with light and dark brand svgs ([e02505d](https://github.com/vsevolodbazhan/narrowkey/commit/e02505d1fb7095cb921045a4ee36b6929299b2e4))
* rewrite readme, split ste docs, add assets and doc checks ([513794d](https://github.com/vsevolodbazhan/narrowkey/commit/513794de32112c96c67ec06fc84cbab1f2eeaabc))


### Code Refactoring

* remove cloudtrail reconciliation ([c9ddf02](https://github.com/vsevolodbazhan/narrowkey/commit/c9ddf027843b0e3a5a4f9fce4f4b1caaf2ded93b))
