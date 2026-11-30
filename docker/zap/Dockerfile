# ZAP stable 2.17.1 (a security release) plus the beta scan rule add-ons (not bundled in the stable image).
# Versions, URLs and SHA-256 come from the ZAP marketplace manifest (zaproxy/zap-admin ZapVersions-2.17.xml), verified 2026-11-29;
# pscanrulesBeta v50 and ascanrulesBeta v67 are still the latest releases in zaproxy/zap-extensions and both declare not-before-version 2.17.0.
# Alpha rule packs are NOT installed: alpha means experimental and unstable by ZAP's own definition.
FROM docker.io/zaproxy/zap-stable:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c

ARG PSCANRULES_BETA_VERSION=50
ARG PSCANRULES_BETA_SHA256=a979f7cd5d8be10e0338b417e006ec1e2f6ec79101010d570ddb5199892e921b
ARG ASCANRULES_BETA_VERSION=67
ARG ASCANRULES_BETA_SHA256=81e84d592b1f7ad803470bcc8d8b659d4f7e21370546a482b606207e57a7db69

USER root
RUN set -eu \
 && base=https://github.com/zaproxy/zap-extensions/releases/download \
 && curl -fsSL -o /zap/plugin/pscanrulesBeta-beta-${PSCANRULES_BETA_VERSION}.zap \
      "${base}/pscanrulesBeta-v${PSCANRULES_BETA_VERSION}/pscanrulesBeta-beta-${PSCANRULES_BETA_VERSION}.zap" \
 && echo "${PSCANRULES_BETA_SHA256}  /zap/plugin/pscanrulesBeta-beta-${PSCANRULES_BETA_VERSION}.zap" | sha256sum -c - \
 && curl -fsSL -o /zap/plugin/ascanrulesBeta-beta-${ASCANRULES_BETA_VERSION}.zap \
      "${base}/ascanrulesBeta-v${ASCANRULES_BETA_VERSION}/ascanrulesBeta-beta-${ASCANRULES_BETA_VERSION}.zap" \
 && echo "${ASCANRULES_BETA_SHA256}  /zap/plugin/ascanrulesBeta-beta-${ASCANRULES_BETA_VERSION}.zap" | sha256sum -c - \
 && chown zap:zap /zap/plugin/pscanrulesBeta-beta-*.zap /zap/plugin/ascanrulesBeta-beta-*.zap
USER zap
