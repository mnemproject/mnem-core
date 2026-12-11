"""mnem_core.shard_audit — the codebook commit audit (sharding + write-through-the-commit-engine).

Pure: paths + source strings in, a deterministic report out (checked_at injected). Includes a run over
mnembyte-shaped paths to prove the recon's PASS (all sharded, no flat-growing folder) is reproduced.
"""
from mnem_core.shard_audit import (FAMILY_NUMERIC, FAMILY_TIME, FAMILY_UUID, audit_paths,
                                  audit_write_mechanisms, build_report, classify_path,
                                  classify_write_source)

AT = "2026-07-27T00:00:00Z"


# ---- Check A: classify_path -------------------------------------------------------------------------
def test_classify_hash_prefix_yff4():
    c = classify_path("/members/ab/cd/member123.yobj")
    assert c["folder"] == "/members" and c["sharded"] and "YFF-4" in c["shard_styles"]


def test_classify_daily_yff3():
    c = classify_path("/likes/2026-07/27/like1.yobj")
    assert c["sharded"] and "YFF-2/3" in c["shard_styles"] and "YFF-3-day" in c["shard_styles"]


def test_classify_weekly_yff1():
    c = classify_path("/posts/W2900/uuid.yobj")
    assert c["sharded"] and c["shard_styles"] == ["YFF-1"]


def test_classify_composite_date_plus_hash():
    c = classify_path("/feed/2026-07/27/ab/cd/post1.yobj")
    assert c["sharded"] and "YFF-2/3" in c["shard_styles"] and "YFF-4" in c["shard_styles"]


def test_classify_flat_leaf():
    c = classify_path("/config/settings.yobj")
    assert not c["sharded"] and c["shard_styles"] == [] and c["folder"] == "/config"


def test_immediate_parent_must_be_shard_not_just_an_ancestor():
    # reviewer finding 1: a flat unbounded folder NESTED under a shard prefix must NOT pass.
    c = classify_path("/tenants/ab/cd/documents/doc1.yobj")
    assert c["sharded"] is False, "immediate parent 'documents' is flat — must not count as sharded"
    assert "YFF-4" in c["shard_styles"]  # the ab/cd ancestors are still reported, but don't grant a pass


def test_flat_folder_nested_under_shard_prefix_is_flagged():
    r = audit_paths(["/tenants/ab/cd/documents/doc1.yobj", "/tenants/ab/cd/documents/doc2.yobj"],
                    checked_at=AT)
    assert r["violations"], "an unbounded flat folder under a shard prefix must be a violation"


def test_classify_top_level_singleton():
    c = classify_path("/whoami.yobj")
    assert not c["sharded"] and c["folder"] == "/whoami.yobj"  # no middle segments


# ---- Check A: the broadened bucket vocabulary (mnembyte's real shard shapes) ------------------------
def test_classify_two_char_id_prefix_is_a_uuid_bucket():
    # mnembyte's _shard2 first-4-chars: "alice" -> al/ic (an alphanumeric PREFIX, not hex).
    c = classify_path("/members/al/ic/alice.yobj")
    assert c["sharded"] and c["parent_family"] == FAMILY_UUID and "YFF-4" in c["shard_styles"]


def test_classify_username_shard_with_pad_char():
    # _username_shard pads a short username to 6 with '-': "alice" -> al/ic/e-.
    c = classify_path("/directory/al/ic/e-/alice.yobj")
    assert c["sharded"] and c["parent_family"] == FAMILY_UUID


def test_classify_username_shard_all_pad_finest_segment():
    # a SHORT username ("bob") pads the finest segment to all-pad "--" — still a mechanical bucket.
    c = classify_path("/directory/bo/b-/--/bob.yobj")
    assert c["sharded"] and c["parent_family"] == FAMILY_UUID


def test_classify_full_date_bucket_is_time():
    c = classify_path("/x/2026-07-27/leaf.yobj")
    assert c["sharded"] and c["parent_family"] == FAMILY_TIME and "date" in c["shard_styles"]


def test_classify_datetime_minute_bucket_is_time():
    # mnembyte post path: /<YYYY>/W<week>/<YYYY-MM-DD>/<YYYY-MM-DD-HH-MM>/<uuid>.yobj
    c = classify_path("/2026/W2951/2026-07-27/2026-07-27-14-30/abc12345.yobj")
    assert c["sharded"] and c["parent_family"] == FAMILY_TIME
    assert {"YFF-1", "date", "datetime"} <= set(c["shard_styles"])


def test_semantic_two_char_ancestor_does_not_make_a_flat_leaf_sharded():
    # a LONGER semantic parent stays flat even under short-token ancestors (finding-1 holds).
    c = classify_path("/liked/ab/cd/postid/artifacts/img.png")
    assert c["sharded"] is False and c["parent_family"] is None


# ---- Check A: shard families ({uuid/hash | time}) ---------------------------------------------------
def test_hash_prefix_parent_family_is_uuid():
    c = classify_path("/members/ab/cd/x.yobj")
    assert c["parent_family"] == FAMILY_UUID and FAMILY_UUID in c["shard_families"]


def test_daily_parent_family_is_time():
    c = classify_path("/likes/2026-07/27/like1.yobj")
    assert c["parent_family"] == FAMILY_TIME and FAMILY_TIME in c["shard_families"]


def test_numeric_sub_bucket_parent_family_is_numeric():
    # W<week>/<minute> — a finer numeric sub-bucket below a coarser time shard (accepted, ambiguous).
    c = classify_path("/posts/W2900/12345/uuid.yobj")
    assert c["sharded"] and c["parent_family"] == FAMILY_NUMERIC


def test_flat_parent_has_no_family():
    c = classify_path("/config/settings.yobj")
    assert c["parent_family"] is None and c["shard_families"] == []


def test_audit_paths_tags_folder_family():
    r = audit_paths(["/members/ab/cd/x.yobj", "/likes/2026-07/27/l.yobj"], checked_at=AT)
    fams = {f["folder"]: f["families"] for f in r["folders"]}
    assert fams["/members"] == [FAMILY_UUID] and fams["/likes"] == [FAMILY_TIME]


# ---- Check A: audit_paths (folder verdicts) ---------------------------------------------------------
def test_flat_growing_folder_is_a_violation():
    r = audit_paths(["/config/a.yobj", "/config/b.yobj"], checked_at=AT)  # 2 flat leaves under /config
    assert r["violations"] and r["violations"][0]["folder"] == "/config"
    assert next(f for f in r["folders"] if f["folder"] == "/config")["verdict"] == "flat-growing"


def test_flat_singleton_is_bounded_ok():
    r = audit_paths(["/whoami.yobj"], checked_at=AT)
    assert r["violations"] == []
    assert r["folders"][0]["verdict"] == "flat-bounded"


def test_sharded_folder_passes():
    r = audit_paths(["/members/ab/cd/x.yobj", "/members/ef/01/y.yobj"], checked_at=AT)
    assert r["violations"] == []
    assert r["folders"][0]["verdict"] == "sharded"


# ---- Check B: write mechanism ----------------------------------------------------------------------
def test_classify_kilai_source():
    c = classify_write_source("res = StudioPush(...).push_package(book_uuid=b, leaves=ls, ...)")
    assert c["kilai"] and not c["raw_suspect"]


def test_classify_session_write_source():
    c = classify_write_source("self._session.record_and_schedule(action, window)")
    assert c["session_write"] and not c["raw_suspect"]


def test_classify_engine_source_is_not_suspect():
    c = classify_write_source("chain.update_custodian_metadata(...)  # inside anchor_actions + build_commit")
    assert c["raw_anchor"] and c["engine"] and not c["raw_suspect"]


def test_classify_raw_anchor_is_suspect():
    # a bare update_custodian_metadata with NO engine/front-end markers = a raw write to migrate
    c = classify_write_source("stack.file_yobj(...); chain.update_custodian_metadata(ch, to_kuri=k, ...)")
    assert c["raw_anchor"] and not c["engine"] and c["raw_suspect"]


def test_audit_write_mechanisms_flags_raw():
    src = {"clean.py": "KilaiLocal(...).push_shallow(...)",
           "raw.py": "chain.update_custodian_metadata(ch, to_kuri=k)"}
    r = audit_write_mechanisms(src, checked_at=AT)
    files = {s["file"]: s for s in r["sites"]}
    assert files["clean.py"]["mechanisms"] == ["kilai"] and not files["clean.py"]["raw_suspect"]
    assert files["raw.py"]["raw_suspect"] and r["violations"][0]["file"] == "raw.py"


# ---- combined report + the mnembyte baseline -------------------------------------------------------
def test_build_report_passed_true_on_clean():
    rep = build_report(paths=["/members/ab/cd/x.yobj"],
                       source_by_file={"w.py": "StudioPush(...).push_package(...)"}, checked_at=AT)
    assert rep["passed"] and rep["sharding"]["violations"] == [] and rep["write"]["violations"] == []


def test_build_report_passed_false_on_flat_growing():
    rep = build_report(paths=["/config/a.yobj", "/config/b.yobj"], checked_at=AT)
    assert rep["passed"] is False and rep["sharding"]["violations"]


def test_mnembyte_baseline_paths_all_pass():
    # REAL instantiated leaf paths mnembyte's path builders emit (literal shard segments, ground truth from
    # its _shard2 / _username_shard / yff.shard usage — see tests/test_shard_audit_baseline.py in the
    # mnembyte suite, which regenerates these from the builders themselves). All 14 record folders sharded.
    mnembyte = [
        "/members/al/ic/alice.yobj",                                    # _shard2 first-4-chars prefix
        "/members/by-principal/c6/dc/c6dc71f5...a44dfad646.yobj",       # _shard2 over a blake3 hex
        "/directory/al/ic/e-/alice.yobj",                              # _username_shard, '-' pad
        "/lists/ec/0d/ec0d6db1a1955821aff2b0e290db19db.yobj",
        "/api-keys/ke/y1/key-1a2b3c4d.yobj",
        "/approvals/al/ic/alice.yobj",
        "/profiles/al/ic/alice.yobj",
        "/2026/W2951/2026-07-27/2026-07-27-14-30/abc12345.yobj",       # post: week/date/datetime
        "/feed/2026-07/27/ee/20/post-abc123.yobj",                     # date ∘ hash-prefix
        "/follows/ad/9a/ad9ab08f24c659a392cfb1ef5d6efa5c.yobj",
        "/follow-policy/al/ic/alice.yobj",
        "/likes/2026-07/27/like-abc123.yobj",
        "/reposts/2026-07/27/repost-abc123.yobj",
        "/flags/2026-07/27/1d/72/flag-abc123.yobj",
    ]
    r = audit_paths(mnembyte, checked_at=AT)
    assert r["violations"] == [], f"expected mnembyte to pass, got {r['violations']}"
    assert all(f["verdict"] == "sharded" for f in r["folders"])
