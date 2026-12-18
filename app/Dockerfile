# ledger-api container image. Build context is the repo root (see compose.yaml).
# Base images are pinned by digest; scripts/check-pins.sh keeps these in sync with images.env.
# Works with both the classic builder and BuildKit (no BuildKit-only syntax).

ARG JDK_IMAGE=eclipse-temurin:25-jdk-noble@sha256:0538ad255ad3893e3598b0b46f0314ae258481d483428c28f0ec3743602ac210
ARG JRE_IMAGE=eclipse-temurin:25-jre-noble@sha256:4d4dcd22a86e89648ddee73ca484ae307df38d26c33a7475fe0b0458d2da2c0e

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
