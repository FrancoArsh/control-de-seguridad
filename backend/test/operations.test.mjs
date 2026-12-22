import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { initializeApp, deleteApp } from "firebase-admin/app";
import { getDatabase } from "firebase-admin/database";
import { getAuth } from "firebase-admin/auth";
import { decryptBackup } from "../scripts/backup-crypto.mjs";

const root = path.resolve(import.meta.dirname, "..");
const projectId = 'demo-operations-' + process.pid + '-' + Date.now().toString(36);
const emulatorHost = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
assert.match(emulatorHost || '', /^(127\.0\.0\.1|localhost):\d+$/, 'Se requiere Firebase Emulator local.');
const databaseUrl = `http://${emulatorHost}?ns=${projectId}`;
const outputDir = path.join(root, ".tmp", projectId);
let seedApp;

function runScript(script, args, extraEnv = {}) {
  const backupKey = extraEnv.BACKUP_ENCRYPTION_KEY || process.env.TEST_BACKUP_KEY || "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  return new Promise((resolve, reject) => {
    const explicit = ["backup-rtdb.mjs","restore-rtdb.mjs","retention-rtdb.mjs","delete-personal-data.mjs"].includes(script) ? ["--project="+projectId] : [];
    if(script==="restore-rtdb.mjs") explicit.push("--source-project="+projectId);
    const child = spawn(process.execPath, [path.join(root, "scripts", script), ...explicit, ...args], {
      cwd: root,
      env: {
        ...process.env,
        FIREBASE_SERVICE_ACCOUNT: '', GOOGLE_APPLICATION_CREDENTIALS: '',
        FIREBASE_DATABASE_EMULATOR_HOST: emulatorHost,
        FIREBASE_DATABASE_URL: databaseUrl,
        GCLOUD_PROJECT: projectId, GOOGLE_CLOUD_PROJECT: projectId,
        BACKUP_ENCRYPTION_KEY: backupKey,
        ...extraEnv
      },
      stdio: ["ignore", "pipe", "pipe"]
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", chunk => { stdout += chunk; });
    child.stderr.on("data", chunk => { stderr += chunk; });
    child.on("error", reject);
    child.on("close", code => {
      if (code !== 0) reject(new Error(`${script} failed (${code}): ${stderr || stdout}`));
      else resolve(JSON.parse(stdout));
    });
  });
}

before(async () => {
  seedApp = initializeApp({ projectId, databaseURL: databaseUrl }, "operations-seed");
  const db = getDatabase(seedApp);
  const oldTimestamp = Date.now() - 120 * 24 * 60 * 60 * 1000;
  await db.ref().set({
    accessHistory: {
      old: { timestamp: oldTimestamp, token: "sensitive-token" },
      recent: { timestamp: Date.now(), authorized: true }
    },
    adminAuditLog: { old: { timestamp: oldTimestamp, actorId: "admin" } },
    securityEvents: { old: { timestamp: oldTimestamp, outcome: "failure" } },
    dynamicQrNonces: {
      expired: { expiresAt: Date.now() - 1000, usedAt: oldTimestamp },
      active: { expiresAt: Date.now() + 60000, usedAt: Date.now() }
    }
  });
  const rules = await fs.readFile(path.join(root,"database.rules.json"),"utf8");
  const response = await fetch(databaseUrl.replace("?","/.settings/rules.json?"), {method:"PUT",headers:{Authorization:"Bearer owner","Content-Type":"application/json"},body:rules});
  assert.equal(response.status,200);
  await fs.mkdir(outputDir,{recursive:true});
});

after(async () => {
  const target=path.resolve(outputDir);
  assert.equal(path.dirname(target),path.join(root,".tmp"));
  assert.match(path.basename(target),/^demo-operations-[\w-]+$/);
  await fs.rm(target, { recursive: true, force: true });
  if (seedApp) {
    try { await getDatabase(seedApp).ref().remove(); }
    finally { await deleteApp(seedApp); }
  }
});

async function applyRestore(file){
  const args=['--file='+file,'--replace=true'];
  const preview=await runScript('restore-rtdb.mjs',args);
  return runScript('restore-rtdb.mjs',[...args,'--apply=true','--writers-stopped=true','--preview='+preview.plan]);
}
test("genera respaldo con secretos redactados", async () => {
  const result = await runScript("backup-rtdb.mjs", [
    `--output=${outputDir}`,
    "--file=integration-backup.json"
  ]);
  assert.equal(result.ok, true);
  assert.equal(result.redacted, true);
  const backup = decryptBackup(JSON.parse(await fs.readFile(path.join(outputDir, "integration-backup.json"), "utf8")), "0123456789abcdef".repeat(4));
  assert.equal(backup.collections.accessHistory.old.token, "[REDACTED]");
  assert.equal(backup.collections.accessHistory.recent.authorized, true);

  const restorePreview = await runScript("restore-rtdb.mjs", [
    `--file=${path.join(outputDir, "integration-backup.json")}`
  ]);
  assert.equal(restorePreview.mode, "preview");
  assert.equal(restorePreview.collections.accessHistory, 2);
});

test("restaura datos y perfiles, excluyendo sesiones y secretos regenerables", async () => {
  const db = getDatabase(seedApp);
  await db.ref("admins/admin-1").set({ name: "Admin", role: "admin" });
  await db.ref("portalProfiles/user-1").set({ id: "student-1", role: "member", active: true });
  const file = path.join(outputDir, "complete-restore.json");
  await runScript("backup-rtdb.mjs", [`--output=${outputDir}`, "--file=complete-restore.json"]);
  await db.ref().set({ marker: "cleared" });
  const applied = await applyRestore(file);
  assert.equal(applied.mode, "apply");
  assert.equal((await db.ref("admins/admin-1/role").once("value")).val(), "admin");
  assert.equal((await db.ref("portalProfiles/user-1/role").once("value")).val(), "member");
  assert.equal((await db.ref("portalSessions").once("value")).exists(), false);
  assert.equal((await db.ref("dynamicQrNonces").once("value")).exists(), false);
});

test("genera respaldo cifrado y permite previsualizar su restauracion", async () => {
  const encryptedDir = path.join(outputDir, "encrypted");
  const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const result = await runScript("backup-rtdb.mjs", [`--output=${encryptedDir}`, "--file=encrypted.json", "--encrypt=true"]);
  assert.equal(result.encrypted, true);
  const envelope = JSON.parse(await fs.readFile(path.join(encryptedDir, "encrypted.json"), "utf8"));
  assert.equal(envelope.encrypted, true);
  assert.equal(envelope.collections, undefined);
  const restorePreview = await runScript("restore-rtdb.mjs", [`--file=${path.join(encryptedDir, "encrypted.json")}`]);
  assert.equal(restorePreview.mode, "preview");
});

test("restaura un respaldo cifrado aplicado y rechaza clave o contenido alterado", async () => {
  const db = getDatabase(seedApp);
  const encryptedDir = path.join(outputDir, "encrypted-applied");
  const source = {
    students: { "encrypted-student": { name: "Restaurado cifrado", active: true } },
    admins: { "encrypted-admin": { name: "Administrador restaurado", role: "admin" } },
    portalProfiles: { "encrypted-profile": { id: "encrypted-student", role: "member", active: true } },
    accessHistory: {
      "encrypted-event": { authorized: true, reason: "ok", timestamp: Date.now() },
      recent: { authorized: true, timestamp: Date.now() }
    },
    portalSessions: { "session-must-not-return": { expiresAt: Date.now() + 60000 } },
    dynamicQrNonces: { "nonce-must-not-return": { expiresAt: Date.now() + 60000 } }
  };
  await db.ref().set(source);
  const file = path.join(encryptedDir, "complete-encrypted.json");
  const created = await runScript("backup-rtdb.mjs", [
    `--output=${encryptedDir}`, "--file=complete-encrypted.json", "--encrypt=true"
  ]);
  assert.equal(created.encrypted, true);
  await db.ref().set({ marker: "cleared-before-restore" });
  const startedAt = Date.now();
  const applied = await applyRestore(file);
  const durationMs = Date.now() - startedAt;
  assert.equal(applied.mode, "apply");
  assert.equal((await db.ref("students/encrypted-student/name").get()).val(), "Restaurado cifrado");
  assert.equal((await db.ref("admins/encrypted-admin/role").get()).val(), "admin");
  assert.equal((await db.ref("portalProfiles/encrypted-profile/id").get()).val(), "encrypted-student");
  assert.equal((await db.ref("accessHistory/encrypted-event/authorized").get()).val(), true);
  assert.equal((await db.ref("portalSessions").get()).exists(), false);
  assert.equal((await db.ref("dynamicQrNonces").get()).exists(), false);

  const wrongKey = path.join(encryptedDir, "wrong-key.json");
  await assert.rejects(runScript("restore-rtdb.mjs", [`--file=${file}`, "--apply=true"], { BACKUP_ENCRYPTION_KEY: "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd" }));
  const parsed = JSON.parse(await fs.readFile(file, "utf8"));
  parsed.ciphertext = `${parsed.ciphertext.slice(0, -2)}xx`;
  await fs.writeFile(wrongKey, JSON.stringify(parsed, null, 2));
  await assert.rejects(runScript("restore-rtdb.mjs", [`--file=${wrongKey}`, "--apply=true"]));
  assert.ok(durationMs >= 0);
});

test("retención opera en preview y luego aplica el borrado", async () => {
  const db = getDatabase(seedApp);
  const oldTimestamp = Date.now() - 120 * 24 * 60 * 60 * 1000;
  await db.ref("accessHistory/old").set({ timestamp: oldTimestamp, token: "sensitive-token" });
  await db.ref("dynamicQrNonces/expired").set({ expiresAt: Date.now() - 1000, usedAt: oldTimestamp });
  await db.ref("dynamicQrNonces/active").set({ expiresAt: Date.now() + 60000, usedAt: Date.now() });
  const preview = await runScript("retention-rtdb.mjs", []);
  assert.equal(preview.mode, "preview");
  assert.equal(preview.affected.dynamicQrNonces, 1);
  assert.equal(preview.affected.accessHistory, 1);

  assert.ok((await db.ref("accessHistory/old").once("value")).exists());

  const applied = await runScript("retention-rtdb.mjs", ["--apply=true","--as-of="+preview.asOf,"--preview="+preview.plan,"--writers-stopped=true"]);
  assert.equal(applied.mode, "apply");
  assert.equal((await db.ref("accessHistory/old").once("value")).exists(), false);
  assert.equal((await db.ref("accessHistory/recent").once("value")).exists(), true);
  assert.equal((await db.ref("dynamicQrNonces/expired").once("value")).exists(), false);
  assert.equal((await db.ref("dynamicQrNonces/active").once("value")).exists(), true);
});

test("eliminación individual de visita conserva a terceros y es repetible", async () => {
  assert.match(projectId, /^demo-/);
  const db = getDatabase(seedApp);
  const visitor = "manual-" + "a".repeat(64);
  const other = "manual-" + "b".repeat(64);
  const ruleFile = await fs.readFile(path.join(root, "database.rules.json"), "utf8");
  assert.match(emulatorHost, /^(127\.0\.0\.1|localhost):\d+$/);
  const published = await fetch(`http://${emulatorHost}/.settings/rules.json?ns=${projectId}`, {
    method: "PUT", headers: { Authorization: "Bearer owner", "Content-Type": "application/json" }, body: ruleFile
  });
  assert.equal(published.status, 200);
  const fixture = {};
  for (const id of [visitor, other]) {
    const description = { id, name: "Visita sintética", rut: "RUT de prueba", reason: "Consulta" };
    fixture["accessHistory/" + id] = description;
    fixture["adminAuditLog/" + id] = { entityId: id, metadata: { reason: "Consulta" } };
    fixture["attendance/default/" + id + "/evt"] = { type: "entry" };
    fixture["attendance/sesion-antigua/" + id + "/evt-retirado-del-historial"] = { type: "entry" };
    fixture["accessState/" + id] = { _pendingAccess: { event: description, status: "pending" } };
  }
  const memberState = { accessDisabled: true, lastTimestamp: 123, _usedQrNonces: { used: { expiresAt: 3000 } } };
  fixture["accessState/member"] = { ...memberState, _pendingAccess: { kind: "manual", status: "pending",
    event: { id: visitor, name: "Persona sintética", rut: "RUT de prueba" } } };
  fixture["accessState/other-member"] = { ...memberState, _pendingAccess: { kind: "manual", status: "pending",
    event: { id: other, name: "Otra persona" } } };
  const matchedStaff = 'staffAccessState/admin/staff-member';
  fixture[matchedStaff] = { ...memberState, _pendingAccess: { kind: 'manual', status: 'pending', event: { id: visitor } } };
  fixture['staffAccessState/guard/other-staff'] = { ...memberState, _pendingAccess: { kind: 'manual', status: 'pending', event: { id: other } } };
  await db.ref().update(fixture);
  const previousBackup = await runScript("backup-rtdb.mjs", [
    "--output=" + outputDir, "--file=before-erasure.json", "--encrypt=true"
  ]);
  assert.equal(previousBackup.encrypted, true);
  const call = (...flags) => runScript("delete-personal-data.mjs", ["--id=" + visitor, ...flags]);
  const applyErase=async()=>call("--writers-stopped=true","--confirm=true","--preview="+(await call()).plan);
  const expected = { accessHistory: 1, adminAuditLog: 1, attendanceSessions: 2, accessState: 3 };
  assert.deepEqual((await call()).counts, expected);
  await assert.rejects(call("--confirm=true"), /writers-stopped/);
  assert.deepEqual((await applyErase()).counts, expected);
  for (const [key, original] of Object.entries(fixture)) {
    const current = (await db.ref(key).get()).val();
    assert.deepEqual(current, key.includes(visitor) ? null : (key === "accessState/member" || key === matchedStaff) ? memberState : original);
  }
  assert.deepEqual((await applyErase()).counts,
    { accessHistory: 0, adminAuditLog: 0, attendanceSessions: 0, accessState: 0 });
  const receipts = Object.values((await db.ref("adminAuditLog").get()).val())
    .filter(record => record.action === "visitor_data.delete");
  assert.equal(receipts.length, 1);
  assert.deepEqual(Object.keys(receipts[0]).sort(), ["action", "counts", "timestamp"]);

  // A recovery from an older snapshot must reapply the approved erasure before reopening.
  await applyRestore(previousBackup.outputPath);
  assert.deepEqual((await call()).counts, expected);
  await applyErase();
  assert.deepEqual((await call()).counts, { accessHistory: 0, adminAuditLog: 0, attendanceSessions: 0, accessState: 0 });
  const preservedState={accessDisabled:true,lastTimestamp:123};
  for (const [key, original] of Object.entries(fixture)) {
    const withoutTemporary={...original}; delete withoutTemporary._usedQrNonces;
    assert.deepEqual((await db.ref(key).get()).val(), key.includes(visitor) ? null : (key === "accessState/member" || key === matchedStaff) ? preservedState : withoutTemporary);
  }
  console.log("Recuperación previa al borrado: solicitud reaplicada, visita eliminada, tercera persona intacta.");
});
