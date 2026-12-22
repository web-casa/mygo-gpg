#!/usr/bin/env bash
set -euo pipefail
umask 077

WARN_ONLY=0
PROFILE_ARG=""

for arg in "$@"; do
  case "$arg" in
    --warn-only)
      WARN_ONLY=1
      ;;
    -h|--help)
      echo "Usage: $0 [--warn-only] [coverprofile]"
      echo "  Runs 'go test -short -coverprofile=<tmp> ./internal/...' when no coverprofile is given."
      echo "  Gates:"
      echo "    - Core security packages (audit, crypto, vault, pgp, backup): >= 80.0% each"
      echo "    - Total ./internal/... statement coverage: >= 70.0%"
      exit 0
      ;;
    *)
      if [[ -z "$PROFILE_ARG" ]]; then
        PROFILE_ARG="$arg"
      else
        echo "Error: unexpected argument: $arg" >&2
        exit 2
      fi
      ;;
  esac
done

TMP_PROFILE=""
cleanup() {
  if [[ -n "$TMP_PROFILE" && -f "$TMP_PROFILE" ]]; then
    rm -f "$TMP_PROFILE"
  fi
}
trap cleanup EXIT

if [[ -n "$PROFILE_ARG" ]]; then
  PROFILE="$PROFILE_ARG"
  if [[ ! -f "$PROFILE" ]]; then
    echo "Error: coverprofile not found: $PROFILE" >&2
    exit 2
  fi
else
  TMP_PROFILE="$(mktemp -t mygo-gpg-cover.XXXXXX.out)"
  PROFILE="$TMP_PROFILE"
  echo "Running: go test -short -coverprofile=$PROFILE ./internal/..."
  go test -short -coverprofile="$PROFILE" ./internal/...
fi

# Verify profile is readable by go tool cover.
FUNC_OUT="$(go tool cover -func="$PROFILE")"

MODULE="$(go list -m)"
CORE_PKGS="internal/audit internal/crypto internal/vault internal/pgp internal/backup"
CORE_THRESHOLD="80.0"
TOTAL_THRESHOLD="70.0"

# Compute exact statement coverage per package directly from coverprofile blocks
# (deduplicating file:range entries, taking max hit count, matching go tool cover)
# and also cross-check total from 'go tool cover -func'.
AWK_RESULT="$(
  awk -v mod="$MODULE" -v core_list="$CORE_PKGS" -v core_min="$CORE_THRESHOLD" -v total_min="$TOTAL_THRESHOLD" '
  BEGIN {
    n = split(core_list, tmp, " ")
    for (i = 1; i <= n; i++) {
      core[tmp[i]] = 1
      core_order[i] = tmp[i]
      core_count = n
    }
  }
  /^mode:/ { next }
  NF >= 3 {
    blk = $1
    stmts = $2 + 0
    cnt = $3 + 0
    # Strip trailing :start.col,end.col to get file path
    file = blk
    sub(/:[0-9]+\.[0-9]+,[0-9]+\.[0-9]+$/, "", file)
    # Strip filename to get package path
    pkg = file
    sub(/\/[^\/]+$/, "", pkg)
    if (mod != "" && index(pkg, mod "/") == 1) {
      pkg = substr(pkg, length(mod) + 2)
    }

    if (!(blk in seen)) {
      seen[blk] = 1
      blk_pkg[blk] = pkg
      blk_stmts[blk] = stmts
      blk_cnt[blk] = cnt
      pkgs[pkg] = 1
    } else if (cnt > blk_cnt[blk]) {
      blk_cnt[blk] = cnt
    }
  }
  END {
    tot_all = 0
    cov_all = 0
    for (blk in seen) {
      p = blk_pkg[blk]
      s = blk_stmts[blk]
      c = (blk_cnt[blk] > 0) ? s : 0
      pkg_tot[p] += s
      pkg_cov[p] += c
      tot_all += s
      cov_all += c
    }

    # Ensure every required core package appears even if absent from profile.
    for (i = 1; i <= core_count; i++) {
      cp = core_order[i]
      if (!(cp in pkgs)) {
        pkgs[cp] = 1
        pkg_tot[cp] = 0
        pkg_cov[cp] = 0
      }
    }

    # Sort package names
    np = 0
    for (p in pkgs) {
      names[++np] = p
    }
    for (i = 1; i <= np; i++) {
      for (j = i + 1; j <= np; j++) {
        if (names[i] > names[j]) {
          t = names[i]; names[i] = names[j]; names[j] = t
        }
      }
    }

    failed = 0
    printf "\n%-26s %10s %10s %10s   %s\n", "Package", "Coverage", "Gate", "Statements", "Status"
    printf "%-26s %10s %10s %10s   %s\n", "--------------------------", "----------", "----------", "----------", "------"
    for (i = 1; i <= np; i++) {
      p = names[i]
      t = pkg_tot[p] + 0
      c = pkg_cov[p] + 0
      pct = (t > 0) ? (c * 100.0 / t) : 0.0
      if (p in core) {
        gate_str = sprintf(">= %.1f%%", core_min)
        if (t > 0 && pct + 1e-9 >= core_min) {
          status = "PASS"
        } else {
          status = "FAIL"
          failed = 1
        }
      } else {
        gate_str = "-"
        status = "INFO"
      }
      printf "%-26s %9.1f%% %10s %4d/%-5d   %s\n", p, pct, gate_str, c, t, status
    }

    tot_pct = (tot_all > 0) ? (cov_all * 100.0 / tot_all) : 0.0
    printf "%-26s %10s %10s %10s   %s\n", "--------------------------", "----------", "----------", "----------", "------"
    tot_gate = sprintf(">= %.1f%%", total_min)
    if (tot_all > 0 && tot_pct + 1e-9 >= total_min) {
      tot_status = "PASS"
    } else {
      tot_status = "FAIL"
      failed = 1
    }
    printf "%-26s %9.1f%% %10s %4d/%-5d   %s\n\n", "TOTAL (./internal/...)", tot_pct, tot_gate, cov_all, tot_all, tot_status
    if (failed) {
      exit 1
    }
  }' "$PROFILE"
)" && STATUS=0 || STATUS=$?

echo "$AWK_RESULT"

GO_TOOL_TOTAL="$(printf '%s\n' "$FUNC_OUT" | awk '/^total:/ {print $NF}')"
AWK_TOTAL="$(printf '%s\n' "$AWK_RESULT" | awk '/^TOTAL \(\.\/internal\/\.\.\.\)/ {print $3}')"
echo "go tool cover -func total: ${GO_TOOL_TOTAL:-N/A}"

# Cross-check awk total percentage against 'go tool cover -func' total (must match within 0.2%).
if [[ -z "$GO_TOOL_TOTAL" || -z "$AWK_TOTAL" ]]; then
  echo "ERROR: unable to parse coverage totals for cross-check (awk=${AWK_TOTAL:-N/A}, go_tool=${GO_TOOL_TOTAL:-N/A})." >&2
  exit 1
fi
CROSS_CHECK="$(awk -v a="${AWK_TOTAL%\%}" -v b="${GO_TOOL_TOTAL%\%}" 'BEGIN {
  if (a !~ /^[0-9]+(\.[0-9]+)?$/ || b !~ /^[0-9]+(\.[0-9]+)?$/) {
    print "INVALID"
    exit 1
  }
  diff = a - b
  if (diff < 0) diff = -diff
  if (diff > 0.2 + 1e-9) {
    printf "MISMATCH:%.1f\n", diff
    exit 1
  }
  printf "OK:%.1f\n", diff
}')" || {
  echo "ERROR: coverage total cross-check failed (awk=${AWK_TOTAL}, go_tool=${GO_TOOL_TOTAL}, result=${CROSS_CHECK})." >&2
  exit 1
}

if [[ "$STATUS" -ne 0 ]]; then
  if [[ "$WARN_ONLY" -eq 1 ]]; then
    echo "WARNING: coverage gate failed (--warn-only set, exiting 0)." >&2
    exit 0
  fi
  echo "ERROR: coverage gate failed." >&2
  exit 1
fi

echo "Coverage gates PASSED."
