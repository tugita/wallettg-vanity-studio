import fs from 'node:fs';
import {wordlist} from '@scure/bip39/wordlists/english.js';
if(wordlist.length!==2048)throw new Error('BIP39 English wordlist must contain exactly 2048 words');
let data='',offsets=[];
for(const word of wordlist){if(!/^[a-z]+$/.test(word))throw Error('Unexpected BIP39 word');offsets.push(Buffer.byteLength(data));data+=word+'\0';}
if(Buffer.byteLength(data)>=65536)throw Error('Wordlist too large');
function arr(name,type,a,cols=16){let r=`CONST_GPU ${type} ${name}[${a.length}] = {\n`;for(let i=0;i<a.length;i+=cols)r+=' '+a.slice(i,i+cols).join(',')+',\n';return r.replace(/,\n$/,'\n')+'};\n';}
const chars=[...Buffer.from(data)];
const header='#pragma once\n#include "crypto_core.h"\n'+arr('BIP39_OFFSETS','uint16_t',offsets)+arr('BIP39_CHARS','unsigned char',chars,24);
fs.writeFileSync('bip39_wordlist.h',header);
console.log(`BIP39 CUDA constants: ${offsets.length} words; ${chars.length} bytes; file bip39_wordlist.h`);
