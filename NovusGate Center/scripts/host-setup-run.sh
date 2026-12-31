#!/bin/bash
# Center > Server setup: what a server that runs for months needs (automatic
# security updates, time sync, the Docker log limit), for servers that were
# installed before the installer set these up.
#
#   check          says what is set up and what is missing. Changes nothing.
#   apply <list>   sets up the named components (updates,time,docker-logs),
#                  each only where it is missing, and verifies the result.
#
# Exit codes: 0 everything asked for is set up, @@EXIT_SETUP_MISSING@@ the
# check found something missing, 1 a component could not be set up.
set -u
@@SHELL_HELPERS@@
@@HOST_SETUP_FN@@

case "${1:-}" in
  check)
    hs_info "Checking this server (nothing is changed)..."
    if host_setup_check; then
      hs_ok "Everything is set up."
    else
      exit @@EXIT_SETUP_MISSING@@
    fi
    ;;
  apply)
    if [ -z "${2:-}" ]; then
      echo "usage: $0 apply updates,time,docker-logs" >&2
      exit 2
    fi
    if host_setup_apply "$2"; then
      hs_ok "Done: everything asked for is set up and verified."
    else
      hs_err "Not everything could be set up: see the [ERROR] lines above."
      exit 1
    fi
    ;;
  *)
    echo "usage: $0 check | apply updates,time,docker-logs" >&2
    exit 2
    ;;
esac
