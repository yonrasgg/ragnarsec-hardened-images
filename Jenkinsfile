// RagnarSec Hardened Images — Jenkins multibranch pipeline.
//
// This file qualifies images alongside the protected Actions route checks.
// It validates the complete changed-recipe plan and deduplicated build parents,
// runs the public contract
// checks and a pinned secret scan, and never writes to a registry unless the
// PUBLISH parameter is enabled on `main` and the approval step is accepted.
// A green build is not proof of image security; it records that the declared
// controls ran for this commit.
//
// Branch model: development (integration) -> staging (validation) -> main
// (release). A staging build must be contained in development; a main build
// must be contained in staging.
//
// Job requirements (owned by Jenkins, not by this repository):
// - multibranch pipeline with a non-shallow checkout;
// - an x86_64 agent labeled `ragnarsec-linux` with python3, git, docker and buildx;
// - PR builds infer IMAGE from the diff (tools/select_image.py); IMAGE stays a
//   parameter for manual runs. Promotion builds (target staging/main) validate
//   linux/amd64 and linux/arm64 in parallel, each on its native agent;
// - dedicated AArch64 agent labeled `ragnarsec-linux-arm64`, with
//   the same rootless Docker and guarded egress contract; never the controller;
// - a selected buildx builder using the `docker` driver so validated local
//   parent tags are visible to dependent builds before publication;
// - credentials id `ragnarsec-registry` (username/password) for publication;
// - credentials ids `ragnarsec-cosign-key` (file) and `ragnarsec-cosign-password`
//   (secret text) for digest signing and verification;
// - a required status check named after this job, configured in the ruleset.

pipeline {
  // Control, AMD64 validation and publication share the sole AMD64 executor.
  // Only the ARM64 branch acquires another node; it binds its own Docker socket.
  agent { label 'ragnarsec-linux' }

  options {
    skipDefaultCheckout()
    timeout(time: 300, unit: 'MINUTES')
    disableConcurrentBuilds()
    buildDiscarder(logRotator(numToKeepStr: '30'))
  }

  parameters {
    choice(
      name: 'IMAGE',
      choices: [
        '',
        'ragnarsec-alertmanager',
        'ragnarsec-arcane',
        'ragnarsec-base',
        'ragnarsec-base-min',
        'ragnarsec-builder',
        'ragnarsec-buildkit',
        'ragnarsec-clamav',
        'ragnarsec-grafana',
        'ragnarsec-iac',
        'ragnarsec-minio',
        'ragnarsec-nginx',
        'ragnarsec-nginx-proxy-manager',
        'ragnarsec-node-exporter',
        'ragnarsec-postgres',
        'ragnarsec-postgres-exporter',
        'ragnarsec-prometheus',
        'ragnarsec-python-base',
        'ragnarsec-python-pdf',
        'ragnarsec-rabbitmq',
        'ragnarsec-redis-exporter',
        'ragnarsec-scanopy',
        'ragnarsec-socket-proxy',
        'ragnarsec-trivy',
        'ragnarsec-valkey',
        'ragnarsec-wgdashboard'
      ],
      description: 'Empty = all changed recipes and shared parents. An explicit image cannot omit another changed recipe. Release remains single-image.'
    )
    booleanParam(
      name: 'PUBLISH',
      defaultValue: false,
      description: 'Publish validated digests. Requires main and approval.'
    )
    string(
      name: 'PLATFORMS',
      defaultValue: 'linux/amd64,linux/arm64',
      description: 'Comma-separated platforms validated and published by this build.'
    )
    string(
      name: 'IMAGE_TAG_SUFFIX',
      defaultValue: '',
      description: 'Optional suffix appended to the generated image tag.'
    )
    booleanParam(
      name: 'NATIVE_ARM64',
      defaultValue: false,
      description: 'Legacy parameter; leave false. Promotion always validates both native runners.'
    )
  }

  environment {
    DOCKER_HOST = "unix://${env.XDG_RUNTIME_DIR}/docker.sock"
    DOCKER_CONTEXT = ''
    PYTHONDONTWRITEBYTECODE = '1'
    IMAGE = "${params.IMAGE ?: ''}"
    PLATFORMS = "${params.PLATFORMS}"
    CI_NATIVE_ARM64 = "${params.NATIVE_ARM64 == true ? 'true' : 'false'}"
    CI_PUBLISH_REQUESTED = "${params.PUBLISH == true ? 'true' : 'false'}"
    CI_CAPTURE_PLAN_CONTEXT = 'true'
    CI_ROOT = "${WORKSPACE_TMP}/ragnarsec-ci"
    CI_TOOLS = "${WORKSPACE_TMP}/ragnarsec-ci/tools"
    VALIDATION_OUTPUT = "${WORKSPACE_TMP}/ragnarsec-ci/image-validation"
    DOCKER_CONFIG = "${WORKSPACE_TMP}/ragnarsec-ci/docker-auth"
    TRIVY_CACHE_DIR = "${WORKSPACE_TMP}/ragnarsec-ci/trivy-cache"
  }

  stages {
    stage('Control') {
      stages {
      stage('Checkout SCM') {
        steps {
          checkout scm
        }
      }

      stage('Provenance') {
        steps {
          sh '''
            set -euo pipefail
            python3 tools/ci_docker_endpoint.py
            test "$(git rev-parse --is-shallow-repository)" = "false" || {
              echo 'STOP: complete history required; configure a non-shallow checkout.' >&2
              exit 2
            }
            require_traceable() {
              branch="$1"
              commit="$2"
              message="$3"
              git fetch --no-tags origin "+refs/heads/${branch}:refs/remotes/origin/${branch}"
              if git merge-base --is-ancestor "$commit" "origin/${branch}"; then
                return 0
              fi
              tree="$(git rev-parse "${commit}^{tree}")"
              if git log --format='%T' "origin/${branch}" | grep -x "$tree" >/dev/null; then
                return 0
              fi
              echo "STOP: ${message}" >&2
              exit 2
            }
            target="${CHANGE_TARGET:-$BRANCH_NAME}"
            if [ -n "${CHANGE_TARGET:-}" ]; then
              source="${CHANGE_BRANCH#yonrasgg:}"
              head="$(git --no-replace-objects rev-parse --verify HEAD)"
              case "$target" in
                staging|main)
                  # Both ordinary and exact-tree candidates use the target's
                  # protected evaluator. No branch/date/PR-specific exception.
                  bash tools/verify_protected_promotion.sh "$source" "$target" "$head"
                  ;;
              esac
            else
              case "$target" in
                staging)
                  require_traceable development HEAD 'staging commit is not traceable to development.'
                  ;;
                main)
                  require_traceable staging HEAD 'main commit is not traceable to staging.'
                  ;;
              esac
            fi
          '''
        }
      }

      stage('Contract') {
        steps {
          dir('ci-summary') { deleteDir() }
          // Retire transfer paths used by the earlier revision of this PR.
          dir('validation-artifacts') { deleteDir() }
          dir('validation-amd64') { deleteDir() }
          dir('validation-arm64') { deleteDir() }
          sh 'rm -f -- ragnarsec-ci-image'
          sh '''
            set -euo pipefail
            test -n "${WORKSPACE_TMP:-}" || {
              echo 'STOP: WORKSPACE_TMP is required to keep CI artifacts outside the checkout.' >&2
              exit 2
            }
            test "$(git rev-parse --is-shallow-repository)" = "false" || {
              echo 'STOP: complete history required; configure a non-shallow checkout.' >&2
              exit 2
            }
            python3 -m unittest discover -s tests -p 'test_public*.py'
            python3 tools/publication_guard.py . --history
          '''
        }
      }

      stage('Promotion route') {
        when { expression { env.CHANGE_TARGET == 'development' } }
        steps {
          dir('ci-route') { deleteDir() }
          sh '''
            set -euo pipefail
            mkdir -m 700 ci-route
            bash tools/verify_protected_promotion.sh "${CHANGE_BRANCH#yonrasgg:}" \
              development "$(git rev-parse --verify HEAD)" | tee ci-route/promotion-route.json
          '''
        }
        post {
          always {
            archiveArtifacts artifacts: 'ci-route/promotion-route.json'
          }
          cleanup {
            dir('ci-route') { deleteDir() }
          }
        }
      }

      stage('Tools') {
        steps {
          sh '''
            set -euo pipefail
            test "$(uname -m)" = x86_64 || { echo 'STOP: control stages require the x86_64 agent.' >&2; exit 2; }
            : "${CI_ROOT:?}"
            # Jenkins may reuse the workspace; the installer requires a new
            # directory and validation receipts must never survive a build.
            rm -rf "$CI_ROOT"
            mkdir -m 700 -p "$CI_ROOT"
            python3 tools/install_ci_tools.py "$CI_TOOLS"
          '''
        }
      }

      stage('Secret scan') {
        steps {
          sh '''
            set -euo pipefail
            export PATH="$CI_TOOLS:$PATH"
            cfg="$CI_ROOT/gitleaks.toml"
            cat > "$cfg" <<'GITLEAKS_CONFIG'
[extend]
useDefault = true
GITLEAKS_CONFIG
            gitleaks git . --log-opts='--all --full-history' \
              --config "$cfg" --gitleaks-ignore-path "$CI_ROOT/no-ignore" \
              --ignore-gitleaks-allow --redact=100 --no-banner
            gitleaks dir . \
              --config "$cfg" --gitleaks-ignore-path "$CI_ROOT/no-ignore" \
              --ignore-gitleaks-allow --redact=100 --no-banner
          '''
        }
      }

      stage('Plan') {
        steps {
          sh '''
            set -euo pipefail
            target="${CHANGE_TARGET:-$BRANCH_NAME}"
            test "$CI_NATIVE_ARM64" = false || {
              echo 'STOP: the legacy NATIVE_ARM64 flag must be false.' >&2
              exit 2
            }
            if [ -n "${CHANGE_TARGET:-}" ] && [ "$CI_PUBLISH_REQUESTED" != false ]; then
              echo 'STOP: PR builds cannot request publication.' >&2
              exit 2
            fi
            set --
            case "$target" in
              development|staging|main)
                set -- --require-changed-image
                python3 -c 'from tools.image_ci import platforms; import sys; sys.exit(set(platforms()) != {"linux/amd64", "linux/arm64"})' || {
                  echo 'STOP: promotion requires both native platforms.' >&2
                  exit 2
                }
                ;;
            esac
            if [ -n "${CHANGE_TARGET:-}" ]; then
              git fetch --no-tags origin "+refs/heads/${target}:refs/remotes/origin/${target}"
              base="origin/${target}"
            else
              if [ -z "${IMAGE:-}" ]; then
                echo 'STOP: select IMAGE explicitly for a branch build.' >&2
                exit 2
              fi
              base=HEAD
            fi
            umask 077
            # Jenkins may omit empty environment values on the first automatic
            # build. Export the selector's auto mode for the Python observer too.
            export IMAGE="${IMAGE:-}"
            python3 tools/select_image.py --image "${IMAGE:-}" --plan --base "$base" --head HEAD "$@" > "$CI_ROOT/validation-plan.json"
            python3 -c 'import json,sys; roots=json.load(open(sys.argv[1]))["selected_images"]; print(roots[0] if len(roots)==1 else "")' "$CI_ROOT/validation-plan.json" > "$CI_ROOT/image"
            python3 tools/image_ci.py plan --plan-file "$CI_ROOT/validation-plan.json"
            if [ "$target" = "development" ]; then
              echo 'Development build: plan only; full image validation runs on staging.'
            fi
          '''
          script {
            env.CI_VALIDATION_PLAN = readFile("${env.CI_ROOT}/validation-plan.json")
            env.CI_VALIDATION_IMAGE = sh(script: 'cat "$CI_ROOT/image"', returnStdout: true).trim()
            env.CI_SOURCE_REVISION = sh(script: 'git rev-parse --verify HEAD', returnStdout: true).trim()
            env.CI_BUILD_DATE = sh(script: "date -u +'%Y-%m-%dT%H:%M:%SZ'", returnStdout: true).trim()
            def suffix = params.IMAGE_TAG_SUFFIX ? "-${params.IMAGE_TAG_SUFFIX}" : ''
            env.CI_IMAGE_TAG = "sha-${env.CI_SOURCE_REVISION}-${env.BUILD_NUMBER}${suffix}"
          }
        }
      }

      }
    }

    stage('Validate') {
      when {
        anyOf {
          expression { (env.CHANGE_TARGET ?: env.BRANCH_NAME) == 'staging' }
          expression { (env.CHANGE_TARGET ?: env.BRANCH_NAME) == 'main' }
        }
      }
      // Each platform validates the same source on its native agent.
      parallel {
        stage('Validate linux/amd64') {
          environment { CI_PLATFORM = 'linux/amd64'; CI_RUNNER_ARCH = 'amd64' }
          steps {
            script { validatePlatform() }
          }
        }
        stage('Validate linux/arm64') {
          agent { label 'ragnarsec-linux-arm64' }
          environment { CI_PLATFORM = 'linux/arm64'; CI_RUNNER_ARCH = 'arm64' }
          steps {
            checkout scm
            script {
              validatePlatform()
              dir("${pwd(tmp: true)}/ragnarsec-ci/arm64") {
                stash name: 'validation-arm64', includes: '*'
              }
            }
          }
          post {
            cleanup {
              sh '''
                set -euo pipefail
                export DOCKER_HOST="unix://${XDG_RUNTIME_DIR:?}/docker.sock"
                export CI_ROOT="${WORKSPACE_TMP:?}/ragnarsec-ci"
                export DOCKER_CONFIG="$CI_ROOT/docker-auth"
                if [ -f tools/ci_docker_reclaim.py ] &&
                   [ -n "${CI_IMAGE_TAG:-}" ]; then
                  python3 tools/ci_docker_endpoint.py --config-only
                  python3 tools/ci_docker_reclaim.py current --arch "$CI_RUNNER_ARCH" --tag "$CI_IMAGE_TAG"
                fi
              '''
              dir("${pwd(tmp: true)}/ragnarsec-ci") { deleteDir() }
            }
          }
        }
      }
    }

    stage('Verify native handoff') {
      when {
        anyOf {
          expression { (env.CHANGE_TARGET ?: env.BRANCH_NAME) == 'staging' }
          expression { (env.CHANGE_TARGET ?: env.BRANCH_NAME) == 'main' }
        }
      }
      steps {
        dir("${env.CI_ROOT}/arm64") { unstash 'validation-arm64' }
        sh '''
          set -euo pipefail
          # The same AMD64 node already proved its rootless daemon. After
          # Buildx, verify the now-existing private config instead of requiring absence.
          python3 tools/ci_docker_endpoint.py --config-only
          python3 tools/validation_handoff.py assemble --plan-file "$CI_ROOT/validation-plan.json" \
            --tag "$CI_IMAGE_TAG" --revision "$CI_SOURCE_REVISION" --directory "$CI_ROOT" \
            --output "$VALIDATION_OUTPUT"
          cat "$CI_ROOT/amd64/validate.log" "$CI_ROOT/arm64/validate.log" > "$CI_ROOT/validate.log"
          mkdir -m 700 "$WORKSPACE/ci-summary"
          set --
          if [ -n "${CHANGE_TARGET:-}" ]; then
            set -- --context "$CI_ROOT/validation-context.json"
          fi
          python3 tools/validation_summary.py --output "$VALIDATION_OUTPUT" --log "$CI_ROOT/validate.log" \
            --commit "$CI_SOURCE_REVISION" --target "${CHANGE_TARGET:-$BRANCH_NAME}" \
            --run-url "${BUILD_URL:-}" --write "$WORKSPACE/ci-summary" \
            --plan-file "$CI_ROOT/validation-plan.json" --tag "$CI_IMAGE_TAG" "$@"
        '''
        archiveArtifacts artifacts: 'ci-summary/summary.md, ci-summary/summary.json, ci-summary/validation-plan.json, ci-summary/validation-context.json, ci-summary/validated.json, ci-summary/*.cdx.json, ci-summary/SHA256SUMS'
      }
      post {
        cleanup {
          dir('ci-summary') { deleteDir() }
        }
      }
    }

    stage('Publish') {
      when {
        allOf {
          expression { params.PUBLISH }
          expression { env.BRANCH_NAME == 'main' }
        }
      }
      steps {
        input message: 'Publish the validated digests to the registry?', ok: 'Publish'
        withCredentials([
          usernamePassword(
            credentialsId: 'ragnarsec-registry',
            usernameVariable: 'REGISTRY_USER',
            passwordVariable: 'REGISTRY_TOKEN'
          ),
          file(credentialsId: 'ragnarsec-cosign-key', variable: 'COSIGN_KEY'),
          string(credentialsId: 'ragnarsec-cosign-password', variable: 'COSIGN_PASSWORD')
        ]) {
          sh '''
            set -euo pipefail
            export PATH="$CI_TOOLS:$PATH"
            test -n "$CI_VALIDATION_IMAGE" || { echo "STOP: release must select one image." >&2; exit 2; }
            python3 tools/release_signing_guard.py
            export PUBLICATION_ENABLED=true
            test "$(git rev-parse --verify HEAD)" = "$CI_SOURCE_REVISION" || {
              echo 'STOP: publication checkout changed after native validation.' >&2
              exit 2
            }
            printf '%s' "$REGISTRY_TOKEN" | docker login ghcr.io -u "$REGISTRY_USER" --password-stdin
            python3 tools/image_ci.py publish --image "$CI_VALIDATION_IMAGE" \
              --tag "$CI_IMAGE_TAG" --output "$VALIDATION_OUTPUT"
          '''
        }
        sh '''
          set -euo pipefail
          : "${BUILD_NUMBER:?}"
          release_dir="$WORKSPACE/.ci/release-$BUILD_NUMBER"
          test -f "$VALIDATION_OUTPUT/release.json" && test ! -L "$VALIDATION_OUTPUT/release.json"
          test ! -e "$release_dir" && test ! -L "$release_dir"
          test ! -L "$WORKSPACE/.ci"
          install -d -m 700 "$WORKSPACE/.ci" "$release_dir"
          printf '%s:%s\n' "$BUILD_NUMBER" "$CI_SOURCE_REVISION" > "$release_dir/.created-by-pipeline"
          python3 tools/release_artifacts.py "$VALIDATION_OUTPUT" "$release_dir"
        '''
        archiveArtifacts artifacts: ".ci/release-${env.BUILD_NUMBER}/release.json, .ci/release-${env.BUILD_NUMBER}/*.cdx.json, .ci/release-${env.BUILD_NUMBER}/*.index.json", fingerprint: true
      }
      post {
        cleanup {
          sh '''
            if [ -n "${BUILD_NUMBER:-}" ]; then
              release_dir="$WORKSPACE/.ci/release-$BUILD_NUMBER"
              if [ -d "$release_dir" ] && [ ! -L "$release_dir" ] && \
                 [ -f "$release_dir/.created-by-pipeline" ] && \
                 [ ! -L "$release_dir/.created-by-pipeline" ] && \
                 [ "$(cat "$release_dir/.created-by-pipeline")" = "$BUILD_NUMBER:$CI_SOURCE_REVISION" ]; then
                for sbom in "$release_dir/"*.cdx.json; do
                  if [ -f "$sbom" ] && [ ! -L "$sbom" ]; then
                    rm -f -- "$sbom"
                  fi
                done
                for index_manifest in "$release_dir/"*.index.json; do
                  if [ -f "$index_manifest" ] && [ ! -L "$index_manifest" ]; then
                    rm -f -- "$index_manifest"
                  fi
                done
                if [ -f "$release_dir/release.json" ] && [ ! -L "$release_dir/release.json" ]; then
                  rm -f -- "$release_dir/release.json"
                fi
                rm -f -- "$release_dir/.created-by-pipeline"
                rmdir -- "$release_dir"
              fi
            fi
          '''
        }
      }
    }
  }

  post {
    always {
      script {
        if (env.CHANGE_TARGET in ['development', 'staging', 'main'] &&
            fileExists("${env.CI_ROOT}/validation-context.json")) {
          catchError(buildResult: 'FAILURE') {
            sh '''
              set -euo pipefail
              mkdir -m 700 "$WORKSPACE/ci-summary"
              install -m 600 "$CI_ROOT/validation-context.json" "$WORKSPACE/ci-summary/validation-context.json"
              install -m 600 "$CI_ROOT/validation-plan.json" "$WORKSPACE/ci-summary/validation-plan.json"
            '''
            archiveArtifacts artifacts: 'ci-summary/validation-context.json'
            archiveArtifacts artifacts: 'ci-summary/validation-plan.json'
          }
          dir('ci-summary') { deleteDir() }
        }
      }
      sh '''
        set -euo pipefail
        if command -v docker >/dev/null 2>&1 &&
           python3 tools/ci_docker_endpoint.py --config-only >/dev/null 2>&1; then
          if [ -n "${CI_IMAGE_TAG:-}" ]; then
            python3 tools/ci_docker_reclaim.py current --arch all --tag "$CI_IMAGE_TAG"
          fi
          docker logout ghcr.io >/dev/null 2>&1 || true
        fi
        # This post step cleans the AMD64 workspace. ARM64 has its own post step.
        if [ -n "${CI_ROOT:-}" ]; then
          rm -rf "$CI_ROOT"
        fi
      '''
    }
    success {
      echo 'Validation completed for the complete image plan. See stage logs for control results.'
    }
    failure {
      echo 'Validation failed. Do not publish or merge on this build.'
    }
  }
}

// Validation of one platform on its native agent. Called from the parallel matrix.
def validatePlatform() {
  sh '''
    set -euo pipefail
    case "$CI_RUNNER_ARCH:$(uname -m)" in
      amd64:x86_64|arm64:aarch64) ;;
      *) echo 'STOP: platform/agent mismatch.' >&2; exit 2 ;;
    esac
    export PLATFORMS="$CI_PLATFORM"
    export CI_NATIVE_ARM64="$([ "$CI_RUNNER_ARCH" = arm64 ] && echo true || echo false)"
    export GIT_COMMIT="$(git rev-parse --verify HEAD)"
    test "$GIT_COMMIT" = "$CI_SOURCE_REVISION" || {
      echo 'STOP: native checkout does not match the control revision.' >&2
      exit 2
    }
    export BUILD_DATE="$CI_BUILD_DATE"
    export DOCKER_HOST="unix://${XDG_RUNTIME_DIR:?}/docker.sock"
    export CI_ROOT="${WORKSPACE_TMP:?}/ragnarsec-ci"
    export CI_TOOLS="$CI_ROOT/tools"
    export DOCKER_CONFIG="$CI_ROOT/docker-auth"
    export TRIVY_CACHE_DIR="$CI_ROOT/trivy-cache"
    if [ "$CI_RUNNER_ARCH" = arm64 ]; then
      rm -rf "$CI_ROOT"
      mkdir -m 700 "$CI_ROOT"
    fi
    umask 077
    printf '%s' "$CI_VALIDATION_PLAN" > "$CI_ROOT/validation-plan.json"
    # A PR checkout may not contain the target's pinned base object. Fetch only
    # that immutable object; do not update branch refs or FETCH_HEAD on a runner.
    base="$(python3 -c 'import json,re,sys; base=json.load(open(sys.argv[1]))["base_sha"]; assert re.fullmatch("[0-9a-f]{40}",base); print(base)' "$CI_ROOT/validation-plan.json")"
    if ! git cat-file -e "${base}^{commit}"; then
      git fetch --no-tags --no-write-fetch-head origin "$base"
    fi
    git cat-file -e "${base}^{commit}"
    test "$(git rev-parse --verify HEAD)" = "$CI_SOURCE_REVISION"
    python3 tools/ci_docker_endpoint.py
    reclaim_arch="$CI_RUNNER_ARCH"
    [ "$CI_RUNNER_ARCH" = amd64 ] && reclaim_arch=all
    python3 tools/ci_docker_reclaim.py stale \
      --arch "$reclaim_arch" --preserve-tag "$CI_IMAGE_TAG" \
      --minimum-free-bytes 8589934592
    mkdir -m 700 "$DOCKER_CONFIG"
    if [ "$CI_RUNNER_ARCH" = arm64 ]; then
      python3 tools/install_ci_tools.py "$CI_TOOLS"
    fi
    export PATH="$CI_TOOLS:$PATH"
    output="$CI_ROOT/$CI_RUNNER_ARCH"
    # Trivy extracts large OCI databases; the agent's /tmp may be tmpfs.
    validation_tmp="$(mktemp -d "$CI_ROOT/validation-tmp.XXXXXXXX")"
    TMPDIR="$validation_tmp" RAGNARSEC_REQUIRE_STAGE_EGRESS=1 python3 tools/image_ci.py validate \
      --plan-file "$CI_ROOT/validation-plan.json" --tag "$CI_IMAGE_TAG" --output "$output" 2>&1 | tee "$CI_ROOT/validate-$CI_RUNNER_ARCH.log"
    mv "$CI_ROOT/validate-$CI_RUNNER_ARCH.log" "$output/validate.log"
    if [ "$CI_RUNNER_ARCH" = arm64 ]; then
      python3 tools/validation_handoff.py pack --plan-file "$CI_ROOT/validation-plan.json" \
        --tag "$CI_IMAGE_TAG" --revision "$CI_SOURCE_REVISION" --directory "$output"
    fi
  '''
}
