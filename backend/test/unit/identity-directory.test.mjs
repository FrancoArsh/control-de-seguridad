
import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeRut, rutVariants } from '../../dist/registry.js';
import { normalizeEmail } from '../../dist/portal-auth.js';
import { profileKind } from '../../dist/identity-directory.js';

test('RUT modulo 11 y formatos chilenos conservan una representacion canonica',()=>{
 for (const v of ['95.873.624-k','95.873.624K','95873624k','95873624-K','  95873624-k ']) assert.equal(normalizeRut(v),'95873624-K');
 for (const v of ['95.873.624-1','95.87.3624-K','095873624-K','95873624--K','95873624-k0',null,95873624]) assert.equal(normalizeRut(v),null);
 assert.ok(rutVariants('95873624-K').includes('95.873.624-k'));
});
test('la normalizacion no elimina puntos o alias del correo ni eleva roles',()=>{
 assert.equal(normalizeEmail('  Nombre.Apellido+Demo@EXAMPLE.TEST '),'nombre.apellido+demo@example.test');
 assert.equal(normalizeEmail('faltadominio@example'),null);
 assert.equal(profileKind('member',{role:'member',tipoUsuario:'Docente'}),'Docente');
 assert.equal(profileKind('member',{role:'docente',tipoUsuario:'Estudiante'}),null);
 assert.equal(profileKind('member',{role:'admin',tipoUsuario:'Docente'}),null);
 assert.equal(profileKind('admin',{role:'guard'}),null);
});
