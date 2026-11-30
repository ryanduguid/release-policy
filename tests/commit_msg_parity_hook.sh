#!/bin/sh
# A stand-in commit-msg hook for tests/test_commit_msg_parity.sh: runs the
# Python hook (.githooks/commit-msg) and the Rust wrapper (scripts/commit-msg)
# on the same message, logs whether their exit codes and standard error match
# byte for byte, then answers as the Python hook did. Tools are named by
# absolute path because the hook tests narrow PATH.
#
# PARITY_ROOT is the checkout, PARITY_BIN the directory holding the
# release-policy binary and PARITY_LOG the log to append to.

msg=$1
python_hook=$PARITY_ROOT/.githooks/commit-msg
wrapper=$PARITY_ROOT/scripts/commit-msg

if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
	# Without Python the Python hook refuses with its own message; the wrapper
	# is run with the same PATH, so it refuses for want of its binary.
	echo "unpaired: no Python on PATH" >>"$PARITY_LOG"
	exec /bin/sh "$wrapper" "$msg"
fi

python_status=0
/bin/sh "$python_hook" "$msg" 2>"$msg.python.err" || python_status=$?
rust_status=0
PATH="$PARITY_BIN:$PATH" /bin/sh "$wrapper" "$msg" 2>"$msg.rust.err" || rust_status=$?

if [ "$python_status" = "$rust_status" ] && /usr/bin/cmp -s "$msg.python.err" "$msg.rust.err"; then
	echo "same: exit $python_status" >>"$PARITY_LOG"
else
	{
		echo "DIFFERENT: exit $python_status (Python) and $rust_status (Rust) for:"
		/bin/cat "$msg"
		/usr/bin/diff "$msg.python.err" "$msg.rust.err"
	} >>"$PARITY_LOG"
fi
/bin/cat "$msg.python.err" >&2
exit "$python_status"
