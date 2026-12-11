"""A shallow push must carry the author's message.

A shallow worktree is the lane an operator pushes a CODE BOOK from, and it landed an unattributed delta:
the compliance record said which paths moved and nothing said why, so the book's history was readable only
by diffing trees. `anchor_actions_delta` already accepted a `summary`; `push_shallow` simply never passed
one. These pin the mapping (the half worth testing) and that the pass-through happens.
"""
from mnem_core.kilai_types import commit_summary_from_message


def test_a_one_line_message_is_a_title_with_no_body():
    assert commit_summary_from_message("fix the thing") == {"title": "fix the thing"}


def test_the_git_convention_splits_subject_from_body():
    got = commit_summary_from_message("fix the thing\n\nbecause the other thing\nwas wrong")
    assert got == {"title": "fix the thing", "body": "because the other thing\nwas wrong"}


def test_a_wrapped_subject_stays_ONE_subject():
    """A subject wrapped over two lines with no blank line between is still the subject — collapsing it
    beats recording a title with a newline in it, which every renderer then has to guess about."""
    assert commit_summary_from_message("fix the thing\nand the other thing") == {
        "title": "fix the thing and the other thing"}


def test_nothing_to_say_is_None_not_an_empty_title():
    """A commit recording `title: ""` is worse than one recording nothing: it looks like a message that
    was written and lost, rather than one that was never written."""
    for empty in (None, "", "   ", "\n\n", "\t\n  \n"):
        assert commit_summary_from_message(empty) is None


def test_leading_and_trailing_whitespace_is_not_part_of_the_message():
    assert commit_summary_from_message("  subject  \n\n  body  ") == {"title": "subject", "body": "body"}


def test_push_shallow_passes_the_message_to_the_ANCHOR():
    """The pass-through, because the mapping being right is worthless if nothing calls it. Stubs the anchor
    and reads back the `summary` it was handed."""
    from mnem_core.action_log import ActionLog
    from mnem_core.kilai import KilaiLocal

    seen = {}

    class Anchor:
        def anchor_actions_delta(self, book_uuid, channel_id, log, **kw):
            seen.update(kw)
            raise RuntimeError("stop here — the summary is what this test is about")

    kl = KilaiLocal.__new__(KilaiLocal)          # no chain, no store: only push_shallow's argument path
    kl._log = ActionLog()
    kl._log.record_add("/a.yobj", leaf_kuri="blake3://leaf", ytype="/ytypes/image/", size=3,
                       content_kuri="blake3://deadbeef", recorded_at="2026-01-01T00:00:00Z")
    kl.local_stack = Anchor()

    class _O:
        book_uuid, channel_id = "b", 1
    kl.origin = _O()

    try:
        kl.push_shallow(signer=object(), committed_at="2026-01-01T00:00:00Z",
                        message="land the fix\n\nand say why")
    except RuntimeError:
        pass
    assert seen.get("summary") == {"title": "land the fix", "body": "and say why"}


def test_push_shallow_with_no_message_passes_no_summary():
    """A push with nothing to say must not invent a summary — it lands, silently, as it always did."""
    from mnem_core.action_log import ActionLog
    from mnem_core.kilai import KilaiLocal

    seen = {}

    class Anchor:
        def anchor_actions_delta(self, book_uuid, channel_id, log, **kw):
            seen.update(kw)
            raise RuntimeError("stop")

    kl = KilaiLocal.__new__(KilaiLocal)
    kl._log = ActionLog()
    kl._log.record_add("/a.yobj", leaf_kuri="blake3://leaf", ytype="/ytypes/image/", size=3,
                       content_kuri="blake3://deadbeef", recorded_at="2026-01-01T00:00:00Z")
    kl.local_stack = Anchor()

    class _O:
        book_uuid, channel_id = "b", 1
    kl.origin = _O()

    try:
        kl.push_shallow(signer=object(), committed_at="2026-01-01T00:00:00Z")
    except RuntimeError:
        pass
    assert seen.get("summary") is None
