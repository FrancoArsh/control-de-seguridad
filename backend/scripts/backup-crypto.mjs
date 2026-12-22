import crypto from 'node:crypto';

function keyFrom(value) {
 if(typeof value!=='string'||!value)throw Error('BACKUP_ENCRYPTION_KEY es obligatorio para respaldos cifrados.');
 const key=/^[a-f0-9]{64}$/i.test(value)?Buffer.from(value,'hex'):strict64(value);
 if(key.length!==32)throw Error('BACKUP_ENCRYPTION_KEY debe ser una clave de 32 bytes en hex o base64.');
 return key;
}
function strict64(value){
 if(typeof value!=='string'||!/^[A-Za-z0-9+/]+={0,2}$/.test(value)||value.length%4!==0)throw Error('Codificación del respaldo inválida.');
 const bytes=Buffer.from(value,'base64');
 if(bytes.toString('base64')!==value)throw Error('Codificación del respaldo inválida.');
 return bytes;
}
export function encryptBackup(value,secret=process.env.BACKUP_ENCRYPTION_KEY){
 const iv=crypto.randomBytes(12);
 const cipher=crypto.createCipheriv('aes-256-gcm',keyFrom(secret),iv,{authTagLength:16});
 const ciphertext=Buffer.concat([cipher.update(JSON.stringify(value),'utf8'),cipher.final()]);
 return {schemaVersion:2,encrypted:true,algorithm:'aes-256-gcm',iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),ciphertext:ciphertext.toString('base64')};
}
export function decryptBackup(envelope,secret=process.env.BACKUP_ENCRYPTION_KEY){
 if(!envelope?.encrypted)return envelope; // offline readers can still inspect legacy test fixtures; restore requires encrypted schema 3.
 if(envelope.schemaVersion!==2||envelope.algorithm!=='aes-256-gcm')throw Error('Formato cifrado no admitido.');
 const iv=strict64(envelope.iv),tag=strict64(envelope.tag),ciphertext=strict64(envelope.ciphertext);
 if(iv.length!==12||tag.length!==16)throw Error('Tamaño de metadatos de cifrado inválido.');
 const decipher=crypto.createDecipheriv('aes-256-gcm',keyFrom(secret),iv,{authTagLength:16});
 decipher.setAuthTag(tag);
 return JSON.parse(Buffer.concat([decipher.update(ciphertext),decipher.final()]).toString('utf8'));
}
