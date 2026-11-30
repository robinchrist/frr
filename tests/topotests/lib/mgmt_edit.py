# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Configuration through vtysh and mgmtd that a test can rely on: every
helper here fails the test when the configuration did not take, or when an
edit that must be refused was not, or changed something.

vtysh reports a rejected command as a '% ...' line and still exits 0, and
exits 1 without any such line when it reaches no daemon. A helper that
looks at neither lets a test go on with configuration it does not have.
The suites of the fork use these helpers and none of their own.

Edits of the model-driven modules go through the MD-CLI's edit command
in an exclusive session of their own, committed at once. There is no
helper that applies an edit and leaves the result to the caller: an edit
either must succeed (edit_ok()) or must be refused (edit_refused()). To
take a node away that may not be there, use edit_ok() with "remove",
which mgmtd applies to an absent node too ("delete" fails on one).
"""

import json
import os

from lib import topotest


# The '% ...' lines that reject nothing, whole lines: mgmtd's note on a
# commit that changed nothing, and its warning on a change of the candidate
# without a lock (mgmtd/mgmt_vty_frontend.c). Any other '% ...' line fails
# the test, other warnings included.
NOTES = (
    "% Configuration applied with notes:",
    "% WARNING: changing candidate datastore without lock.",
)


def rejections(out):
    """The lines of vtysh output that reject a command ('% Unknown
    command', '% Failed to edit configuration', ...): every '% ...' line
    that is not one of NOTES."""
    return [
        line
        for line in out.splitlines()
        if line.lstrip().startswith("%") and line.strip() not in NOTES
    ]


def vtysh_ok(node, what, status, out):
    """The vtysh run that was to succeed did: it exited 0 (a vtysh that
    reaches no daemon exits 1) and rejected no command."""
    bad = rejections(out)
    assert status == 0 and not bad, "%s: %s failed, vtysh exit %s, rejected %s\n%s" % (
        node.name,
        what,
        status,
        bad,
        out,
    )


def vtysh_input_ends(node):
    """vtysh with input from /dev/null, a file or a pipe runs it and exits at
    its end, a last line without a newline included."""
    node.cmd_raises("printf 'show version\\nshow version' > /tmp/two-lines")
    for cmd in (
        "vtysh < /dev/null",
        "vtysh < /tmp/two-lines",
        "cat /tmp/two-lines | vtysh",
    ):
        status, out, err = node.net.cmd_status("timeout 30 " + cmd, warn=False)
        assert status == 0, "%s: exit %s (124: still running after 30 s)\n%s" % (
            cmd,
            status,
            out + err,
        )
        if "two-lines" in cmd:
            assert out.count("FRRouting 1") == 2, out


def config(node, text):
    """Configure node through vtysh with text, from 'configure terminal'
    on. It must succeed, see vtysh_ok()."""
    fname = topotest.get_file(text)
    try:
        status, out, err = node.net.cmd_status("vtysh < %s" % fname, warn=False)
    finally:
        os.unlink(fname)
    vtysh_ok(node, "configuration", status, out + err)
    return out


def vtysh_lines(node, lines):
    """Run lines in one vtysh: exit status and output. vtysh stops at a
    line that fails worse than with a warning (a refused commit, an unknown
    command)."""
    args = " ".join("-c '%s'" % line.replace("'", "'\\''") for line in lines)
    status, out, err = node.net.cmd_status("vtysh " + args, warn=False)
    return status, out + err


def _edit_status(node, op, xpath, data=None):
    """An edit of the MD-CLI, committed in an exclusive session of its own:
    vtysh's exit status and output. Not for a test: nothing is checked
    here."""
    line = "edit %s %s" % (op, xpath)
    if data is not None:
        line += " " + json.dumps(data, separators=(",", ":"))
    return vtysh_lines(
        node, ["/!md-cli", "edit-config exclusive", line, "commit", "quit-config"]
    )


def edit_ok(node, op, xpath, data=None):
    "Apply an edit in the MD-CLI and commit it: it must succeed. Returns the output."
    status, out = _edit_status(node, op, xpath, data)
    vtysh_ok(node, "edit %s %s" % (op, xpath), status, out)
    assert "error" not in out.lower(), out
    return out


def datastore(node, name, xpath):
    "The configuration below xpath in mgmtd's datastore name (running, candidate)."
    out = node.vtysh_cmd(
        "show mgmt datastore-contents %s xpath %s json" % (name, xpath)
    )
    return json.loads(out)


def edit_refused(node, op, xpath, data, message, root, unchanged=None):
    """A commit mgmtd must refuse with message. The running and the
    candidate configuration below root are as before the edit (mgmtd puts
    the candidate back itself), and unchanged(), the caller's check of
    what the configuration drives (its routes, say), passes."""
    before = {name: datastore(node, name, root) for name in ("running", "candidate")}
    out = _edit_status(node, op, xpath, data)[1]
    assert message in out, out
    for name, tree in before.items():
        after = datastore(node, name, root)
        assert after == tree, "the refused edit changed the %s config: %s -> %s" % (
            name,
            tree,
            after,
        )
    if unchanged:
        unchanged()
