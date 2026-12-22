import { sha,ok } from './backup-model.mjs';
export async function eraseVisitor(app, root, id, apply, options = {}) {
  if (!/^manual-[a-f0-9]{64}$/.test(id)) throw new Error("Identificador de visita inválido.");
  // Attendance is partitioned by session. A history record may already have expired.
  const url = new URL(app.options.databaseURL);
  const emulator = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
  let token;
  if (emulator) {
    if (url.host !== emulator || !/^(127\.0\.0\.1|localhost):\d+$/.test(emulator)) {
      throw new Error("El inventario del emulador requiere una URL local coincidente.");
    }
    token = "owner";
  } else {
    if (url.protocol !== "https:" || !/\.(firebaseio\.com|firebasedatabase\.app)$/.test(url.hostname)) {
      throw new Error("URL de Firebase no válida para el inventario.");
    }
    token = (await app.options.credential.getAccessToken()).access_token;
  }
  url.pathname = new URL(root.child("attendance").toString()).pathname + ".json";
  url.searchParams.set("shallow", "true");
  const sessions = await fetch(url, { headers: { Authorization: "Bearer " + token }, redirect: "error" });
  if (!sessions.ok) throw new Error("No se pudo inventariar la asistencia: HTTP " + sessions.status);

  const updates = {};
  const counts = { accessHistory: 0, adminAuditLog: 0, attendanceSessions: 0, accessState: 0 };
  for (const [collection, field] of [["accessHistory", "id"], ["adminAuditLog", "entityId"]]) {
    const records = await root.child(collection).orderByChild(field).equalTo(id).get();
    records.forEach(record => {
      updates[collection + "/" + record.key] = null;
      counts[collection]++;
    });
  }
  for (const session of Object.keys(await sessions.json() || {})) {
    const ref = root.child("attendance").child(session).child(id);
    if ((await ref.limitToFirst(1).get()).exists()) {
      updates["attendance/" + session + "/" + id] = null;
      counts.attendanceSessions++;
    }
  }
  if ((await root.child("accessState").child(id).get()).exists()) {
    updates["accessState/" + id] = null;
    counts.accessState++;
  }
  // A matched RUT may be waiting for publication on a credential's queue.
  // Remove only the matching manual payload. Never delete that member's QR state.
  const pending = await root.child("accessState").orderByChild("_pendingAccess/event/id").equalTo(id).get();
  pending.forEach(state => {
    if (state.key === id || state.child("_pendingAccess/kind").val() !== "manual") return;
    updates["accessState/" + state.key + "/_pendingAccess"] = null;
    counts.accessState++;
  });
  // Use the existing staff status index and preserve the member's credential state.
  await Promise.all(['guard','admin'].map(async role => {
    const staff = await root.child("staffAccessState").child(role).orderByChild("_pendingAccess/status").equalTo("pending").get();
    staff.forEach(state => {
      if (state.child("_pendingAccess/kind").val() !== "manual" || state.child("_pendingAccess/event/id").val() !== id) return;
      updates["staffAccessState/" + role + "/" + state.key + "/_pendingAccess"] = null;
      counts.accessState++;
    });
  }));
  const plan=sha({project:options.projectId||app.options.projectId,id,paths:Object.keys(updates).sort()});
  if(apply&&options.projectId)ok(options.expected===plan,"La vista previa no coincide");
  if (apply && Object.keys(updates).length) {
    const key = root.child("adminAuditLog").push().key;
    updates["adminAuditLog/" + key] = { action: "visitor_data.delete", timestamp: Date.now(), counts };
    await root.update(updates);
  }
  return { ok: true, mode: apply ? "apply" : "preview", scope: "live-visitor-records", plan, counts };
}
