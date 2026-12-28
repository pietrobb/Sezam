"""A database an older server cleared of its delete marks.

Until step 4.1 the server deleted a mark 90 days after the item: it kept the
item's number and hash in ``collected_objects`` and told every device whose
last pull was older to start over (``gc_floor_seq``, answer 410). Today a mark
stays for ever, but such databases exist, and what a device does with them has
to stay right until step 4.7. This is what that server did to them.
"""

from __future__ import annotations

import asyncio
import time


async def _cleanup_tombstones(db, days: int) -> None:
    async with db.transaction() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT gc_floor_seq FROM commit_counter WHERE id = 1 FOR UPDATE")
            floor = (await cur.fetchone() or (0,))[0] or 0
            await cur.execute(
                "SELECT id, commit_seq, object_type, version, payload_hash FROM vault_objects "
                "WHERE is_deleted = 1 AND modified_at < %s",
                (int(time.time() * 1000) - days * 86400 * 1000,),
            )
            # An envelope's mark stayed: collected, a device that was behind
            # brought the access back.
            doomed = {row[0]: row[1:] for row in await cur.fetchall() if row[2] != "envelope"}
            await cur.execute(
                "SELECT id, object_type, parent_ref FROM vault_objects WHERE parent_ref IS NOT NULL")
            children = [(oid, parent) for oid, kind, parent in await cur.fetchall() if kind in ("node", "entry")]
            # So did that of a folder something kept still hangs below.
            while kept := {parent for oid, parent in children if oid not in doomed} & doomed.keys():
                doomed = {oid: row for oid, row in doomed.items() if oid not in kept}
            if doomed:
                await cur.execute(
                    "UPDATE commit_counter SET gc_floor_seq = %s WHERE id = 1",
                    (max(floor, *(seq for seq, *_ in doomed.values())),),
                )
            for oid, (seq, kind, version, payload_hash) in doomed.items():
                if kind in ("node", "entry"):
                    await cur.execute(
                        "INSERT INTO collected_objects (id, version, payload_hash, commit_seq) "
                        "VALUES (%s, %s, %s, %s) ON DUPLICATE KEY UPDATE "
                        "version = VALUES(version), payload_hash = VALUES(payload_hash), "
                        "commit_seq = VALUES(commit_seq)",
                        (oid, version, payload_hash, seq),
                    )
                await cur.execute("DELETE FROM vault_objects WHERE id = %s AND is_deleted = 1", (oid,))
                await cur.execute("DELETE FROM write_acl WHERE node_id = %s", (oid,))


def _gc(db, days: int = 0) -> None:
    """Every mark the server holds is old enough now."""
    for obj in db._storage["vault_objects"]:
        if obj.get("is_deleted"):
            obj["modified_at"] = 0
    asyncio.run(_cleanup_tombstones(db, days))
