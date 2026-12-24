# ledger-api container image. Build context is the repo root (see compose.yaml).
# Base images are pinned by digest; scripts/check-pins.sh keeps these in sync with images.env.
# Works with both the classic builder and BuildKit (no BuildKit-only syntax).

ARG JDK_IMAGE=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1
ARG JRE_IMAGE=eclipse-temurin:25-jre-noble@sha256:e1f573688f5faf6da5726c0edc3a52bfd8b160f512532ba3aa5a37a79d5c9ffb

# ---- build stage: compile with the Maven wrapper, tests run in CI instead
FROM ${JDK_IMAGE} AS build
WORKDIR /src
COPY mvnw ./
COPY .mvn .mvn
COPY pom.xml ./
COPY app/pom.xml app/
COPY authguard-rules/pom.xml authguard-rules/
COPY authguard-testgen/pom.xml authguard-testgen/
# Dependencies get their own layer, rebuilt only when a pom.xml changes.
RUN ./mvnw -B -ntp -q -pl app -am dependency:go-offline
COPY app/src app/src
RUN ./mvnw -B -ntp -pl app -am -DskipTests package \
 && cp app/target/ledger-api-*-exec.jar /src/app.jar

# ---- runtime stage: JRE only, no build tools, no shell scripts of ours
FROM ${JRE_IMAGE}
# Apply Ubuntu security updates that the base image does not have yet (CVE-2026-150246 in login and
# passwd was fixed upstream before the image was rebuilt; decisions D20). The apt lists are removed.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
# Dedicated unprivileged user (CWE-250). Fixed uid/gid so Kubernetes runAsNonRoot can verify it.
RUN groupadd --system --gid 10001 ledger \
 && useradd --system --uid 10001 --gid ledger --no-create-home --shell /usr/sbin/nologin ledger
WORKDIR /app
COPY --from=build /src/app.jar /app/app.jar
# Owned by root and read-only: a compromised process cannot replace its own code.
RUN chown root:root /app/app.jar && chmod 0444 /app/app.jar
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-Djava.io.tmpdir=/tmp", "-jar", "/app/app.jar"]
