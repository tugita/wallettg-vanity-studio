import fs from 'node:fs';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {fileURLToPath} from 'node:url';
process.chdir(path.dirname(fileURLToPath(import.meta.url)));
const args=process.argv.slice(2);
const flag=(name,defaultValue)=>{const i=args.indexOf(name);return i<0?defaultValue:args[i+1]};
const file=flag('--input','v12_results/all_wallets.bin');
const dbpath=flag('--db','v12_results/wallets.sqlite');
const follow=args.includes('--follow');
fs.mkdirSync(path.dirname(path.resolve(dbpath)),{recursive:true});
const db=new DatabaseSync(dbpath);
db.exec('PRAGMA journal_mode=WAL;PRAGMA synchronous=NORMAL;PRAGMA cache_size=-131072;PRAGMA busy_timeout=10000;');
db.exec(fs.readFileSync('db-schema.sql','utf8'));
db.exec('CREATE TABLE IF NOT EXISTS ingest_state (source TEXT PRIMARY KEY, byte_offset INTEGER NOT NULL DEFAULT 0)');
const ins=db.prepare('INSERT OR IGNORE INTO wallets(address,suffix6,suffix3,entropy) VALUES(?,?,?,?)');
const get=db.prepare('SELECT byte_offset FROM ingest_state WHERE source=?');
const put=db.prepare('INSERT INTO ingest_state(source,byte_offset) VALUES(?,?) ON CONFLICT(source) DO UPDATE SET byte_offset=excluded.byte_offset');
const source=path.resolve(file);let offset=Number(get.get(source)?.byte_offset??0);let lastChange=Date.now();
function importOnce(){
 if(!fs.existsSync(file))return 0;
 const size=fs.statSync(file).size;
 if(size<offset)throw Error('Source file truncated: use a NEW --input path; refusing to lose track');
 const records=Math.floor((size-offset)/48);
 if(!records)return 0;
 const fd=fs.openSync(file,'r');const b=Buffer.allocUnsafe(48*4096);let count=0;
 try{
  while(count<records){const take=Math.min(4096,records-count);const n=fs.readSync(fd,b,0,take*48,offset);if(n!==take*48)break;
   db.exec('BEGIN IMMEDIATE');
   try{for(let i=0;i<take;i++){const k=i*48;const ent=Buffer.from(b.subarray(k,k+16));const h=b.subarray(k+16,k+48);const bytes=Buffer.allocUnsafe(36);bytes[0]=0x51;bytes[1]=0;h.copy(bytes,2);let crc=0;for(let j=0;j<34;j++){crc^=bytes[j]<<8;for(let q=0;q<8;q++)crc=crc&0x8000?((crc<<1)^0x1021)&65535:(crc<<1)&65535;}bytes.writeUInt16BE(crc,34);const address=bytes.toString('base64url');ins.run(address,address.slice(-6),address.slice(-3),ent);}
    offset+=take*48;put.run(source,offset);db.exec('COMMIT');count+=take;
   }catch(e){db.exec('ROLLBACK');throw e;}
  }
 }finally{fs.closeSync(fd)}return count;
}
let total=0;
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
while(true){const n=importOnce();total+=n;if(n){lastChange=Date.now();console.log(`[DB] imported=${total} cursor_bytes=${offset} db=${dbpath}`);}if(!follow||Date.now()-lastChange>120000)break;await sleep(1500);}
console.log(`[DB FINISHED] newly_imported=${total}; db=${dbpath}`);db.close();
