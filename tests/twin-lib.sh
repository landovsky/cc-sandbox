# twin-lib.sh — what a rules.toml twin tells `ccsbx selftest` besides its exit code. It exists
# because a skipping twin exits 0, and without a report it reads as a pass; and because an image
# twin must say which privilege path it drove the fence through before a run can be evidence.
# Source it:  . "$(dirname "$0")/twin-lib.sh"
#
#   twin_skip <reason>              print "skip: <reason>", report it, exit 0 (counted as skipped, not pass)
#   twin_path helper|direct         report the path this twin drives the image through
#   twin_direct_only <missing verb> for a twin that can only run in direct mode: under
#                                   CCSBX_ROOT=helper it skips, naming the owner verb it would
#                                   need (none is added for it: the twin never gets docker or root);
#                                   otherwise it reports path direct. The caller still pins
#                                   `export CCSBX_ROOT=direct` on the next line.
#
# The report goes to $CCSBX_TWIN_REPORT (set by internal/rules.Run); run by hand, only the
# printed line remains.

twin_report() { [ -n "${CCSBX_TWIN_REPORT:-}" ] && printf '%s\n' "$*" >> "$CCSBX_TWIN_REPORT"; return 0; }
twin_skip() { echo "skip: $*"; twin_report "skip $*"; exit 0; }
twin_path() { twin_report "path $1"; }
twin_direct_only() {
  if [ "${CCSBX_ROOT:-}" = helper ]; then
    twin_skip "helper mode: this twin needs $* — no owner verb does that, so it is not tested through the root path (#455y)"
  fi
  twin_path direct
}
