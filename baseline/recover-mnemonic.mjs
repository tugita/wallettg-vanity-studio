import {DatabaseSync} from 'node:sqlite';
import {entropyToMnemonic} from '@scure/bip39';
import {wordlist} from '@scure/bip39/wordlists/english.js';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
process.chdir(path.dirname(fileURLToPath(import.meta.url)));
const a=process.argv.slice(2);const option=(f,def)=>{let i=a.indexOf(f);return i<0?def:a[i+1]};
const id=option('--id',null),address=option('--address',null),dbpath=option('--db','v12_results/wallets.sqlite');
if(!id&&!address){console.error('Usage: node recover-mnemonic.mjs --id 123 OR --address UQ... [--db path]');process.exit(2)}
const db=new DatabaseSync(dbpath,{readOnly:true});
const row=id?db.prepare('SELECT id,address,entropy FROM wallets WHERE id=?').get(Number(id)):db.prepare('SELECT id,address,entropy FROM wallets WHERE address=?').get(address);
if(!row)throw Error('Wallet not found');
console.log(`ID: ${row.id}\nAddress: ${row.address}\nBIP39 12 words: ${entropyToMnemonic(Buffer.from(row.entropy),wordlist)}`);
console.log('NOTE: Do not share this phrase; it controls the wallet.');db.close();
