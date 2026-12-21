# Changelog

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
