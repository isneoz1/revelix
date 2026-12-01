// Confiance et inventaire (2.3) : signatures de code vérifiées (Authenticode, Apple, noyau Linux, JAR), inventaire
// logiciel (SBOM, CycloneDX, SPDX, OSV), empreintes d'API des codes d'injection.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { crc32 } from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { call, data, text, put, home, zip, elf64, sample, u32b, ROOT } from './helpers.ts';
import { ALGOS, msfHash } from '../src/native/apihash.ts';
import { osvLookup, cmpVer, cyclonedx, type Component } from '../src/native/sbom.ts';
import { VERSION } from '../src/core/version.ts';
import { attackOf, attackSummary } from '../src/native/triage.ts';
import { parseMacho } from '../src/formats/macho.ts';

const hex = (s: string) => Buffer.from(s.replace(/\s/g, ''), 'hex');
const b64sha = (d: string | Buffer) => createHash('sha256').update(d).digest('base64');

// ───── Signatures de référence, fabriquées une fois avec openssl (clé RSA-2048 d'essai, certificat auto-signé
// « O=Revelix tests, CN=Revelix test signing key », valable cent ans). La clé privée n'est pas conservée.
const CERT_SIG = 'MIIFEwYJKoZIhvcNAQcCoIIFBDCCBQACAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBoIIDXTCCA1kwggJBoAMCAQICFHEAN/k1gsKCyLTOP9QO7MNr70DKMA0GCSqGSIb3DQEBCwUAMDsxFjAUBgNVBAoMDVJldmVsaXggdGVzdHMxITAfBgNVBAMMGFJldmVsaXggdGVzdCBzaWduaW5nIGtleTAgFw0yNjExMjkxMzQ0NDVaGA8yMTI2MTEwNTEzNDQ0NVowOzEWMBQGA1UECgwNUmV2ZWxpeCB0ZXN0czEhMB8GA1UEAwwYUmV2ZWxpeCB0ZXN0IHNpZ25pbmcga2V5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApzoO9Sx6RvkeoqNILrb9dF2HqpKRWxC+YAnjYyU856JLopTbsxukyybkUBoDwVyunbrboNT7HIEgkNpYUUdfT6J27pK2npsMx3i1hkkv25/JDDyJk+AdUCXEt4zcFW5UHKxLhKKO8hCET4T6ekVzvIFqEJ/A0iVfpze4ju60Tb8alx0kIQtnF9bLZzNrlFFiNLulco+PX3MZlj98KrVFrShR+xwFrgTnSM4LhS5MyirxZMatRU3DbUnd0LbCkQOYaFPHD8dmqkynjPACNFyT2IT7G7TWB65SR5AbeeXlnKowbaZPnLAV1Co7b+RHoIRpoy9Jof8eEX2UGmyC9DpdAwIDAQABo1MwUTAdBgNVHQ4EFgQUKacPn3qN1qNsV7GGbzroEUwyemYwHwYDVR0jBBgwFoAUKacPn3qN1qNsV7GGbzroEUwyemYwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAX7tqkaevMEl5bJ562ERV19Ufazi4gJfZv9xq8FYufJnfQWKgLOTFs7TctISUK+2ozo5p1mAu1Q4P9NRL+sQmZQFOquI1iDl5CsMb+pIyO739os0grAJp5YKKT7Qd3Uknp34sYVlrTo2oKtiTkEtsWGGwwDD5fC9lchXLnc6k6b7petJpblIve9/RRh2siHaUVSbWaR5Y8RE7yfrhE6oFfNQRnKZYqJ1CVEzrUUAr7Obtv/uCpu0npKRZ9evMSvs4N8xtiQevgrv2UNhaxjEY4VaKxnWQhqAYd9giv06GLR+dCEhEorZlLljoJNNR8PDId2SrJja9aQMUsclK72x/EzGCAXwwggF4AgEBMFMwOzEWMBQGA1UECgwNUmV2ZWxpeCB0ZXN0czEhMB8GA1UEAwwYUmV2ZWxpeCB0ZXN0IHNpZ25pbmcga2V5AhRxADf5NYLCgsi0zj/UDuzDa+9AyjALBglghkgBZQMEAgEwDQYJKoZIhvcNAQEBBQAEggEAKd60NzJJPdF+yIG3SWIpl5/mcmpx6E7tFQEhIm6otiUXklCu2QxfMSU/XC2ZpLyyFfDOgWKyUY9tpCaOnt1EYCjw4osMV+Fi+lvyVqOI5ykCdUd84zrGlVSWQ31lwGJYOlQXOLyUe/1y2JGLvPpCoJwgABQBB9T6SQJ3RGg7XgcvGg1XpQBWBIfAMVsnJAvu6TrHEN+wAFiTaGhKXZ4SQHDjSRbfv4lr1RV89NoXmTMUa9u0JdAzlvoUpY+7cZ7PAI0xLWn+y7zpFYRBvdvJYLjMK5G+EapDmwmTBZwKRlJ1CzNigFQRjAPSptEz0yNArt3JAbKbPHAOkoWicIHmRA==';
const NOCERT_SIG = 'MIIBsgYJKoZIhvcNAQcCoIIBozCCAZ8CAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBMYIBfDCCAXgCAQEwUzA7MRYwFAYDVQQKDA1SZXZlbGl4IHRlc3RzMSEwHwYDVQQDDBhSZXZlbGl4IHRlc3Qgc2lnbmluZyBrZXkCFHEAN/k1gsKCyLTOP9QO7MNr70DKMAsGCWCGSAFlAwQCATANBgkqhkiG9w0BAQEFAASCAQAp3rQ3Mkk90X7IgbdJYimXn+ZyanHoTu0VASEibqi2JReSUK7ZDF8xJT9cLZmkvLIV8M6BYrJRj22kJo6e3URgKPDiiwxX4WL6W/JWo4jnKQJ1R3zjOsaVVJZDfWXAYlg6VBc4vJR7/XLYkYu8+kKgnCAAFAEH1PpJAndEaDteBy8aDVelAFYEh8AxWyckC+7pOscQ37AAWJNoaEpdnhJAcONJFt+/iWvVFXz02heZMxRr27Ql0DOW+hSlj7txns8AjTEtaf7LvOkVhEG928lguMwrkb4RqkObCZMFnApGUnULM2KAVBGMA9Km0TPTI0Cu3ckBsps8cA6ShaJwgeZE';
const JAR_SIG = 'MIIFfgYJKoZIhvcNAQcCoIIFbzCCBWsCAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBoIIDXTCCA1kwggJBoAMCAQICFHEAN/k1gsKCyLTOP9QO7MNr70DKMA0GCSqGSIb3DQEBCwUAMDsxFjAUBgNVBAoMDVJldmVsaXggdGVzdHMxITAfBgNVBAMMGFJldmVsaXggdGVzdCBzaWduaW5nIGtleTAgFw0yNjExMjkxMzQ0NDVaGA8yMTI2MTEwNTEzNDQ0NVowOzEWMBQGA1UECgwNUmV2ZWxpeCB0ZXN0czEhMB8GA1UEAwwYUmV2ZWxpeCB0ZXN0IHNpZ25pbmcga2V5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApzoO9Sx6RvkeoqNILrb9dF2HqpKRWxC+YAnjYyU856JLopTbsxukyybkUBoDwVyunbrboNT7HIEgkNpYUUdfT6J27pK2npsMx3i1hkkv25/JDDyJk+AdUCXEt4zcFW5UHKxLhKKO8hCET4T6ekVzvIFqEJ/A0iVfpze4ju60Tb8alx0kIQtnF9bLZzNrlFFiNLulco+PX3MZlj98KrVFrShR+xwFrgTnSM4LhS5MyirxZMatRU3DbUnd0LbCkQOYaFPHD8dmqkynjPACNFyT2IT7G7TWB65SR5AbeeXlnKowbaZPnLAV1Co7b+RHoIRpoy9Jof8eEX2UGmyC9DpdAwIDAQABo1MwUTAdBgNVHQ4EFgQUKacPn3qN1qNsV7GGbzroEUwyemYwHwYDVR0jBBgwFoAUKacPn3qN1qNsV7GGbzroEUwyemYwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAX7tqkaevMEl5bJ562ERV19Ufazi4gJfZv9xq8FYufJnfQWKgLOTFs7TctISUK+2ozo5p1mAu1Q4P9NRL+sQmZQFOquI1iDl5CsMb+pIyO739os0grAJp5YKKT7Qd3Uknp34sYVlrTo2oKtiTkEtsWGGwwDD5fC9lchXLnc6k6b7petJpblIve9/RRh2siHaUVSbWaR5Y8RE7yfrhE6oFfNQRnKZYqJ1CVEzrUUAr7Obtv/uCpu0npKRZ9evMSvs4N8xtiQevgrv2UNhaxjEY4VaKxnWQhqAYd9giv06GLR+dCEhEorZlLljoJNNR8PDId2SrJja9aQMUsclK72x/EzGCAecwggHjAgEBMFMwOzEWMBQGA1UECgwNUmV2ZWxpeCB0ZXN0czEhMB8GA1UEAwwYUmV2ZWxpeCB0ZXN0IHNpZ25pbmcga2V5AhRxADf5NYLCgsi0zj/UDuzDa+9AyjALBglghkgBZQMEAgGgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqGSIb3DQEJBTEPFw0yNjExMjkxMzQ0NDVaMC8GCSqGSIb3DQEJBDEiBCCIpExwVpap0SJ79l2ECES7nyXmyyL6b6+myKj8VJSQ+TANBgkqhkiG9w0BAQEFAASCAQBZkZ1j5hsZYyaGnJw/Zs1nltpAENlRpZbtjLs8+TlApsWlMcN1Wa4UqVTjoCCuE0lPqn7QNmeGudmZZD+wEEe7DWBtlx+2EuisApx1ILmlWDXzqFpC24hf1izhOqIa318B5ubX1Fm3T0dcACH8PMKXgAB46VULB+Pu8/1tnY7uH4iZDC+QHVtdjT/835RB4i3sko7ZfVGOUGFPdcPhAacGUf3vM3CEWihiyzVSwHBUE/wDFffsEWVaKOB+uEMEucIT0kh0QhpAwpzcjGzFExRDQEk/S6SxWOyt6UXwRbnTGId4EIqyyi/pPTKAd8FPpzVpVbfWYjry/n2hkLVE7i2A';

// Module du noyau : corps signé, puis PKCS#7, struct module_signature (12 octets) et la marque finale.
const KBODY = Buffer.from('\x7fELF' + 'revelix test kernel module body\n'.repeat(8), 'latin1');
const kmod = (sig: string, body = KBODY) => { const s = Buffer.from(sig, 'base64'); return Buffer.concat([body, s, Buffer.from([0, 0, 2, 0, 0, 0, 0, 0]), u32b(s.length), Buffer.from('~Module signature appended~\n')]); };

// JAR v1 signé : le .SF porte l'empreinte du manifeste entier, de son en-tête et de chaque section.
const JA = Buffer.from('hello revelix\n'), JC = hex('cafebabe00000034');
const MAIN = 'Manifest-Version: 1.0\r\nCreated-By: revelix-tests\r\n\r\n';
const SEC = (n: string, d: Buffer) => `Name: ${n}\r\nSHA-256-Digest: ${b64sha(d)}\r\n\r\n`;
const MF = MAIN + SEC('a.txt', JA) + SEC('b/C.class', JC);
const SF = `Signature-Version: 1.0\r\nSHA-256-Digest-Manifest-Main-Attributes: ${b64sha(MAIN)}\r\nSHA-256-Digest-Manifest: ${b64sha(MF)}\r\nCreated-By: revelix-tests\r\n\r\nName: a.txt\r\nSHA-256-Digest: ${b64sha(SEC('a.txt', JA))}\r\n\r\nName: b/C.class\r\nSHA-256-Digest: ${b64sha(SEC('b/C.class', JC))}\r\n\r\n`;
const jar = (o: Record<string, string | Buffer> = {}) => zip({ 'META-INF/MANIFEST.MF': MF, 'META-INF/TEST.SF': SF, 'META-INF/TEST.RSA': Buffer.from(JAR_SIG, 'base64'), 'a.txt': JA, 'b/C.class': JC, ...o });
const sig = async (f: string) => (await data('verify_signature', { target: f })).signatures[0];

test('verify_signature : module du noyau Linux (signature contrôlée, clé du noyau absente, module altéré)', async () => {
  const ok = await sig(put('sig/ok.ko', kmod(CERT_SIG)));
  assert.equal(ok.verdict, 'signature valide, module intact');
  assert.match(ok.signataire, /CN=Revelix test signing key/);
  const bad = Buffer.from(KBODY); bad[40] ^= 1;
  assert.match((await sig(put('sig/bad.ko', kmod(CERT_SIG, bad)))).verdict, /^signature INVALIDE/);
  const nc = await sig(put('sig/nocert.ko', kmod(NOCERT_SIG)));
  assert.equal(nc.verdict, 'signé (clé du noyau requise pour vérifier)');
  assert.match(nc.emetteur, /Revelix test signing key/);
  assert.equal(nc.algorithme, 'SHA256');
});

test('verify_signature : JAR v1 intact, fichier altéré, manifeste complété (comme jarsigner) ou falsifié', async () => {
  const ok = await sig(put('sig/ok.jar', jar()));
  assert.equal(ok.verdict, 'signature valide, 2 fichiers intacts');
  assert.equal(ok.manifeste, 'concordant');
  assert.match(ok.signataire, /CN=Revelix test signing key/);
  const changed = await sig(put('sig/changed.jar', jar({ 'a.txt': 'hello revelix!\n' })));
  assert.equal(changed.verdict, 'ARCHIVE MODIFIÉE après la signature');
  assert.match(changed.integrite, /a\.txt/);
  // Entrée ajoutée après coup, manifeste complété : les sections signées restent valides, la nouvelle n'est pas couverte
  const Z = Buffer.from('ajout\n'), more = await sig(put('sig/more.jar', jar({ 'META-INF/MANIFEST.MF': MF + SEC('z.txt', Z), 'z.txt': Z })));
  assert.match(more.manifeste, /^concordant section par section/);
  assert.equal(more.verdict, 'signature valide, 2 fichiers intacts');
  assert.match(more.integrite, /non couverts par la signature v1 : z\.txt/);
  // Fichier et manifeste modifiés ensemble : la section signée ne concorde plus
  const A2 = Buffer.from('autre contenu\n'), forged = await sig(put('sig/forged.jar', jar({ 'META-INF/MANIFEST.MF': MAIN + SEC('a.txt', A2) + SEC('b/C.class', JC), 'a.txt': A2 })));
  assert.equal(forged.verdict, 'ARCHIVE MODIFIÉE après la signature (manifeste)');
  assert.match(forged.manifeste, /^DIFFÉRENT \(1 section\(s\) signée\(s\) sur 2/);
});

// APK v2 de référence : archive déterministe (entrées stockées, complétées à 4 Kio), puis bloc de signature fait une fois
// avec la même clé d'essai : empreintes sha256 par tranches et « verity » (arbre de Merkle d'apksig).
const APK_BLOCK = 'QwcAAAAAAAAjBwAAAAAAABqHCXEbBwAAFwcAAM0DAABgAAAAKAAAAAMBAAAgAAAAlhpn69P2Pgock0g41vmReioBsWn45ywPPbYqMUTJ34owAAAAIQQAACgAAAD1eaDWv7IuA1a5HnOU7kQxWtBe2xHeMSrfxdHwIAiK/pAwAAAAAAAAYQMAAF0DAAAwggNZMIICQaADAgECAhRxADf5NYLCgsi0zj/UDuzDa+9AyjANBgkqhkiG9w0BAQsFADA7MRYwFAYDVQQKDA1SZXZlbGl4IHRlc3RzMSEwHwYDVQQDDBhSZXZlbGl4IHRlc3Qgc2lnbmluZyBrZXkwIBcNMjYxMTI5MTM0NDQ1WhgPMjEyNjExMDUxMzQ0NDVaMDsxFjAUBgNVBAoMDVJldmVsaXggdGVzdHMxITAfBgNVBAMMGFJldmVsaXggdGVzdCBzaWduaW5nIGtleTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKc6DvUsekb5HqKjSC62/XRdh6qSkVsQvmAJ42MlPOeiS6KU27MbpMsm5FAaA8Fcrp2626DU+xyBIJDaWFFHX0+idu6Stp6bDMd4tYZJL9ufyQw8iZPgHVAlxLeM3BVuVBysS4SijvIQhE+E+npFc7yBahCfwNIlX6c3uI7utE2/GpcdJCELZxfWy2cza5RRYjS7pXKPj19zGZY/fCq1Ra0oUfscBa4E50jOC4UuTMoq8WTGrUVNw21J3dC2wpEDmGhTxw/HZqpMp4zwAjRck9iE+xu01geuUkeQG3nl5ZyqMG2mT5ywFdQqO2/kR6CEaaMvSaH/HhF9lBpsgvQ6XQMCAwEAAaNTMFEwHQYDVR0OBBYEFCmnD596jdajbFexhm866BFMMnpmMB8GA1UdIwQYMBaAFCmnD596jdajbFexhm866BFMMnpmMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAF+7apGnrzBJeWyeethEVdfVH2s4uICX2b/cavBWLnyZ30FioCzkxbO03LSElCvtqM6OadZgLtUOD/TUS/rEJmUBTqriNYg5eQrDG/qSMju9/aLNIKwCaeWCik+0Hd1JJ6d+LGFZa06NqCrYk5BLbFhhsMAw+XwvZXIVy53OpOm+6XrSaW5SL3vf0UYdrIh2lFUm1mkeWPERO8n64ROqBXzUEZymWKidQlRM61FAK+zm7b/7gqbtJ6SkWfXrzEr7ODfMbYkHr4K79lDYWsYxGOFWisZ1kIagGHfYIr9Ohi0fnQhIRKK2ZS5Y6CTTUfDwyHdkqyY2vWkDFLHJSu9sfxMAAAAAGAIAAAgBAAADAQAAAAEAAD7hPPurkBRVAJ72ahl9CFpOc2jvTBQJ3i25a7wzzzG6Z0DrAUU1HbSKm3fVoAHp76DgLwgE9FVWaERlQAnFvYp55wQKRZ0SwvW6Y8pF3VwwnVeKNcXfHHKc33935qANxVwmJWICSolAAu1gZpdCdJn6g64CTpKnyJjfL8MkTdmc0r7beUAFdsPMVwHiUbabDgB5Qgr8746YE7jSj7V5LTaD6Z6NuKblOD9RfH0EPor1TDy/aMKZo9l5H/OLJja+hI8t/dA4teHM1t8BOi/4r346TuxYze1YwYaXBpKwLdmlT0Dcklzq9TobNwst3XFghwYu9s4HmeRtZmi0hCBZHVkIAQAAIQQAAAABAAA+4Tz7q5AUVQCe9moZfQhaTnNo70wUCd4tuWu8M88xumdA6wFFNR20ipt31aAB6e+g4C8IBPRVVmhEZUAJxb2KeecECkWdEsL1umPKRd1cMJ1XijXF3xxynN9/d+agDcVcJiViAkqJQALtYGaXQnSZ+oOuAk6Sp8iY3y/DJE3ZnNK+23lABXbDzFcB4lG2mw4AeUIK/O+OmBO40o+1eS02g+mejbim5Tg/UXx9BD6K9Uw8v2jCmaPZeR/ziyY2voSPLf3QOLXhzNbfATov+K9+Ok7sWM3tWMGGlwaSsC3ZpU9A3JJc6vU6GzcLLd1xYIcGLvbOB5nkbWZotIQgWR1ZJgEAADCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKc6DvUsekb5HqKjSC62/XRdh6qSkVsQvmAJ42MlPOeiS6KU27MbpMsm5FAaA8Fcrp2626DU+xyBIJDaWFFHX0+idu6Stp6bDMd4tYZJL9ufyQw8iZPgHVAlxLeM3BVuVBysS4SijvIQhE+E+npFc7yBahCfwNIlX6c3uI7utE2/GpcdJCELZxfWy2cza5RRYjS7pXKPj19zGZY/fCq1Ra0oUfscBa4E50jOC4UuTMoq8WTGrUVNw21J3dC2wpEDmGhTxw/HZqpMp4zwAjRck9iE+xu01geuUkeQG3nl5ZyqMG2mT5ywFdQqO2/kR6CEaaMvSaH/HhF9lBpsgvQ6XQMCAwEAAUMHAAAAAAAAQVBLIFNpZyBCbG9jayA0Mg==';
function apkV2(): Buffer {
  const z = zip({ 'AndroidManifest.xml': Buffer.from('revelix test manifest\n'), 'classes.dex': Buffer.concat([Buffer.from('dex\n035\0', 'latin1'), Buffer.alloc(9000, 0x41)]) }, true);
  const eo = z.lastIndexOf(Buffer.from('PK\x05\x06', 'latin1')), cdOff = z.readUInt32LE(eo + 16), block = Buffer.from(APK_BLOCK, 'base64');
  const entries = Buffer.concat([z.subarray(0, cdOff), Buffer.alloc((4096 - (cdOff % 4096)) % 4096)]), eocd = Buffer.from(z.subarray(eo));
  eocd.writeUInt32LE(entries.length + block.length, 16);
  return Buffer.concat([entries, block, z.subarray(cdOff, eo), eocd]);
}

test('verify_signature : APK v2 (empreintes sha256 et verity, signature, certificat), APK altéré', async () => {
  const d = await data('verify_signature', { target: put('sig/v2.apk', apkV2()) }), s = d.signatures[0];
  assert.equal(d.format, 'APK (schémas v2)');
  assert.equal(s.verdict, 'signature valide, contenu intact');
  assert.equal(s.integrite, 'sha256 : intact ; verity (arbre SHA-256) : intact');
  assert.equal(s.signature, 'RSA PKCS#1 SHA-256 : valide ; RSA PKCS#1 SHA-256 (verity) : valide');
  assert.match(s.signataire, /CN=Revelix test signing key/);
  const bad = apkV2(); bad[612] ^= 1;
  const t = (await data('verify_signature', { target: put('sig/v2-altere.apk', bad) })).signatures[0];
  assert.equal(t.verdict, 'APK MODIFIÉ après la signature');
  assert.equal(t.integrite, 'sha256 : MODIFIÉ ; verity (arbre SHA-256) : MODIFIÉ');
});

// Catalogue Windows de référence : liste de confiance (CTL) signée par OpenSSL avec la clé d'essai, qui liste l'empreinte
// SHA-256 du fichier « revelix catalog test\n » sous le nom revelix-test.txt.
const CAT = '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';

test('verify_signature : signature par catalogue (fichier listé, fichier modifié, catalogue lui-même ; fichiers système sous Windows)', async () => {
  const dir = join(home, 'f', 'catroot'); mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'test.cat'), Buffer.from(CAT, 'base64'));
  const ok = await data('verify_signature', { target: put('cat/revelix-test.txt', 'revelix catalog test\n'), catalogs: dir });
  assert.equal(ok.signatures[0].verdict, 'signature valide, fichier intact (listé dans un catalogue signé)');
  assert.equal(ok.signatures[0].integrite, 'empreinte SHA256 listée dans test.cat');
  assert.match(ok.signatures[0].signataire, /CN=Revelix test signing key/);
  assert.equal((await data('verify_signature', { target: put('cat/autre.txt', 'revelix catalog test!\n'), catalogs: dir })).signatures[0].verdict, 'format sans signature de code reconnue');
  const cat = (await data('verify_signature', { target: join(dir, 'test.cat') })).signatures[0];
  assert.equal(cat.verdict, 'signature valide');
  assert.deepEqual([cat.details.membres, cat.details.empreintes, cat.details.fichiers], [1, 'SHA256', ['revelix-test.txt']]);
  await assert.rejects(call('verify_signature', { target: join(dir, 'test.cat'), catalogs: join(dir, 'absent') }), /introuvable/);
  // Sous Windows (la CI y passe aussi), un vrai fichier système, signé par catalogue, et sa copie altérée
  if (process.platform === 'win32' && existsSync('C:/Windows/System32/cmd.exe')) {
    assert.equal((await sig('C:/Windows/System32/cmd.exe')).verdict, 'signature valide, fichier intact (listé dans un catalogue signé)');
    const b = readFileSync('C:/Windows/System32/cmd.exe'); b[0x2000] ^= 1;
    assert.match((await sig(put('cat/cmd-altere.exe', b))).verdict, /^ABSENT DES CATALOGUES/);
  }
});

test('verify_signature : dossier entier, alertes en tête, formats non concernés à part', async () => {
  const dir = join(home, 'f', 'sigdir'); mkdirSync(dir, { recursive: true });
  const bad = Buffer.from(KBODY); bad[40] ^= 1;
  writeFileSync(join(dir, 'ok.ko'), kmod(CERT_SIG)); writeFileSync(join(dir, 'bad.ko'), kmod(CERT_SIG, bad));
  writeFileSync(join(dir, 'prog'), elf64(62, hex('31c0c3'), { syms: { main: 0 } })); writeFileSync(join(dir, 'run'), '#!/bin/sh\necho revelix\n');
  const d = await data('verify_signature', { path: dir });
  assert.deepEqual(d.bilan, { ALERTE: 1, valides: 1, 'non signés': 1, 'non concernés (format sans signature de code)': 1 });
  assert.equal(d.fichiers[0].fichier, 'bad.ko');
});

const net = sample('nuget', 'Newtonsoft.Json.dll');
test('verify_signature : Authenticode réel (Newtonsoft.Json 13.0.3), chaîne, horodatage, copie altérée', { skip: !net && 'échantillon absent (REVELIX_SAMPLES)' }, async () => {
  const s = await sig(net!);
  assert.equal(s.verdict, 'signature valide, fichier intact');
  assert.match(s.signataire, /O=Json\.NET \(\.NET Foundation\)/);
  assert.match(s.horodatage, /^2023-03-08T/);
  assert.equal(s.chaine.complete, true);
  assert.match(s.programme, /^Json\.NET — https:\/\/www\.newtonsoft\.com\/json$/);
  const b = readFileSync(net!); b[0x400] ^= 1;
  assert.match((await sig(put('sig/altere.dll', b))).verdict, /^FICHIER MODIFIÉ après la signature/);
});

const rl = sample('rlib', 'aarch64-apple-darwin', 'rust-std-1.90.0-aarch64-apple-darwin', 'rust-std-aarch64-apple-darwin', 'lib', 'rustlib', 'aarch64-apple-darwin', 'lib');
test('verify_signature : signature de code Apple (ad hoc), chaque page contrôlée, Mach-O universel, page altérée', { skip: !rl && 'échantillon absent (REVELIX_SAMPLES)' }, async () => {
  const std = join(rl!, readdirSync(rl!).find((n) => /^libstd-.*\.dylib$/.test(n))!), s = await sig(std);
  assert.equal(s.verdict, 'signature ad hoc (sans identité), code intact');
  const [, n, m] = /(\d+)\/(\d+) pages conformes/.exec(s.integrite) ?? [];
  assert.ok(Number(n) > 100 && n === m, s.integrite);
  const b = readFileSync(std); b[0x4000] ^= 1;
  assert.match((await sig(put('sig/altere.dylib', b))).verdict, /MODIFIÉ/);
  const fat = await data('verify_signature', { target: join(rl!, 'librustc-stable_rt.asan.dylib') });
  assert.deepEqual(fat.signatures.map((q: any) => q.tranche), ['x86_64', 'x86_64h', 'arm64']);
  assert.ok(fat.signatures.every((q: any) => q.verdict === 'signature ad hoc (sans identité), code intact'));
});

test('sbom : archive (Maven, AndroidX, npm, bibliothèque native, JavaScript), CycloneDX 1.5 et SPDX 2.3', async () => {
  const so = Buffer.concat([Buffer.from('\x7fELF', 'latin1'), Buffer.alloc(60), Buffer.from('\0deflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler \0OpenSSL 1.1.1k  25 Mar 2021\0GCC: (GNU) 9.3.0\0')]);
  const f = put('sbom/app.jar', zip({
    'META-INF/MANIFEST.MF': 'Manifest-Version: 1.0\r\n\r\n',
    'META-INF/maven/com.example/demo/pom.properties': 'groupId=com.example\nartifactId=demo\nversion=1.2.3\n',
    'META-INF/androidx.core_core.version': '1.9.0\n',
    'node_modules/lodash/package.json': JSON.stringify({ name: 'lodash', version: '4.17.20', license: 'MIT' }),
    'node_modules/@scope/pkg/package.json': JSON.stringify({ name: '@scope/pkg', version: '0.1.0' }),
    'lib/x86_64/libfoo.so': so,
    'assets/www/jquery.min.js': '/*! jQuery v3.5.1 | (c) JS Foundation and other contributors | jquery.org/license */\n!function(e){}',
  }));
  const d = await data('sbom', { target: f }), by = Object.fromEntries(d.liste.map((r: any) => [r.composant, r]));
  assert.equal(by['com.example:demo'].purl, 'pkg:maven/com.example/demo@1.2.3');
  assert.equal(by['androidx.core:core'].purl, 'pkg:maven/androidx.core/core@1.9.0');
  assert.equal(by.lodash.purl, 'pkg:npm/lodash@4.17.20');
  assert.equal(by['@scope/pkg'].purl, 'pkg:npm/%40scope/pkg@0.1.0');
  assert.equal(by.zlib.version, '1.2.11');
  assert.equal(by.openssl.version, '1.1.1k');
  assert.equal(by.jQuery.purl, 'pkg:npm/jquery@3.5.1');
  assert.deepEqual(d.outils_de_construction, ['GCC 9.3.0']);
  const cdx = JSON.parse((await call('sbom', { target: f, format: 'cyclonedx' })).text);
  assert.equal(cdx.bomFormat, 'CycloneDX'); assert.equal(cdx.specVersion, '1.5');
  assert.match(cdx.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
  assert.equal(cdx.components.length, d.composants);
  assert.equal(new Set(cdx.components.map((q: any) => q['bom-ref'])).size, d.composants);
  assert.equal(cdx.metadata.component.hashes[0].content, createHash('sha256').update(readFileSync(f)).digest('hex'));
  assert.deepEqual(cdx.metadata.tools.components[0], { type: 'application', author: 'Revelix', name: 'revelix', version: VERSION });
  assert.equal(cdx.dependencies[0].dependsOn.length, d.composants);
  assert.deepEqual(cdx.components.find((q: any) => q.name === 'lodash').licenses, [{ license: { id: 'MIT' } }]);
  const out = join(home, 'f', 'sbom', 'app.spdx.json');
  assert.equal((await data('sbom', { target: f, format: 'spdx', out })).composants, d.composants);
  const sp = JSON.parse(readFileSync(out, 'utf8'));
  assert.equal(sp.spdxVersion, 'SPDX-2.3');
  assert.equal(sp.packages.length, d.composants + 1);
  assert.equal(sp.relationships[0].relationshipType, 'DESCRIBES');
  assert.ok(sp.packages.some((p: any) => p.externalRefs?.[0].referenceLocator === 'pkg:npm/lodash@4.17.20' && p.licenseDeclared === 'MIT'));
  await assert.rejects(call('sbom', { target: f, format: 'spdx', out }), /existe déjà/);
  await assert.rejects(call('sbom', { target: f, vulns: true }), /politique de sécurité/);
});

test('sbom : modules Go lus sans en-tête buildinfo (sentinelles de cmd/go), module principal versionné', async () => {
  const mod = Buffer.concat([hex('3077af0c9274080241e1c107e6d618e6'), Buffer.from('path\texample.com/app/cmd/app\nmod\texample.com/app\tv1.4.0\t\ndep\tgithub.com/pkg/errors\tv0.9.1\th1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n'), hex('f932433186182072008242104116d8f2')]);
  const d = await data('sbom', { target: put('sbom/goapp', elf64(62, hex('31c0c3'), { syms: { main: 0 }, data: Buffer.concat([Buffer.from('go1.22.4\0'), mod]) })) });
  const purls = d.liste.map((r: any) => r.purl);
  assert.ok(purls.includes('pkg:golang/stdlib@1.22.4') && purls.includes('pkg:golang/github.com/pkg/errors@v0.9.1'), JSON.stringify(d.liste));
  assert.match(d.fichier.nom, /\(example\.com\/app\/cmd\/app\)$/);
  assert.equal(d.fichier.version, 'v1.4.0');
});

test('OSV : requête par lots, correctif le plus proche pour la bonne branche, écosystèmes non couverts écartés', async () => {
  const comps: Component[] = [
    { type: 'library', name: 'stdlib', group: 'golang', version: '1.26.5', purl: 'pkg:golang/stdlib@1.26.5', source: 'Go', where: 'x' },
    { type: 'library', name: 'demo', group: 'com.example', version: '1.2.3', purl: 'pkg:maven/com.example/demo@1.2.3', source: 'Maven', where: 'x' },
    { type: 'library', name: 'zlib', version: '1.2.11', purl: 'pkg:generic/zlib@1.2.11', source: 'chaîne de version', where: 'x' },
  ];
  const fake = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith('/querybatch')) {
      assert.deepEqual(JSON.parse(String(init!.body)).queries.map((q: any) => q.package.purl), [comps[0].purl, comps[1].purl], 'noms et versions seulement, hors écosystèmes OSV écartés');
      return new Response(JSON.stringify({ results: [{ vulns: [{ id: 'GO-1' }, { id: 'GO-2' }] }, {}] }));
    }
    const id = u.split('/').pop()!;
    return new Response(JSON.stringify({ id, aliases: [`CVE-2026-000${id.slice(-1)}`], summary: `faille ${id}`, severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }], affected: [{ package: { name: 'stdlib' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.25.13' }, { introduced: '1.26.0-0' }, { fixed: id === 'GO-1' ? '1.26.6' : '1.26.9' }] }] }, { package: { name: 'toolchain' }, ranges: [{ events: [{ fixed: '1.26.7' }] }] }] }));
  }) as typeof fetch;
  const r = await osvLookup(comps, undefined, fake);
  assert.deepEqual([r.asked, r.skipped, r.undetailed], [2, 1, 0]);
  assert.deepEqual(r.vulns.get(comps[0].purl!)!.map((v) => [v.id, v.fixed[0], v.aliases[0]]), [['GO-1', '1.26.6', 'CVE-2026-0001'], ['GO-2', '1.26.9', 'CVE-2026-0002']]);
  assert.equal(r.vulns.has(comps[1].purl!), false);
  assert.ok(cmpVer('1.26.0-0', '1.26.0') < 0 && cmpVer('v0.0.0-20220715151400-c0bba94af5f8', '0.44.0') < 0 && cmpVer('go1.26.10', '1.26.9') > 0 && cmpVer('2.0', '2.0.0') === 0);
  const bom = JSON.parse(cyclonedx({ type: 'application', name: 'x', source: 'fichier analysé', where: 'x' }, comps, [], r.vulns));
  assert.equal(bom.vulnerabilities.length, 2);
  assert.deepEqual(bom.vulnerabilities[0].affects, [{ ref: 'c1' }]);
  assert.equal(bom.vulnerabilities[0].ratings[0].method, 'CVSSv31');
  assert.match(bom.vulnerabilities[0].recommendation, /1\.26\.6/);
});

// Shellcode synthétique : prologue de block_api, push <empreinte Metasploit> ; call ebp (×3), puis table CRC32 alignée
const crcLE = (n: string) => { const b = Buffer.alloc(4); b.writeUInt32LE(crc32(Buffer.from(n)) >>> 0); return b; };
const SC = Buffer.concat([hex('fce8820000006089e531c0'), hex('684c772607ffd5'), hex('6858a453e5ffd5'), hex('68ea0fdfe0ffd5'), crcLE('CreateProcessA'), crcLE('WinExec'), crcLE('ExitProcess')]);

test('api_hashes : valeurs publiées, shellcode, binaire natif (immédiats), confiance, commentaires', async () => {
  // ROR 13 (skape, « Understanding Windows Shellcode ») et Metasploit block_api
  assert.equal(ALGOS.ror13.fn('LoadLibraryA'), 0xec0e4e8e);
  assert.equal(ALGOS.ror13.fn('GetProcAddress'), 0x7c0dfcaa);
  assert.equal(ALGOS.ror13.fn('ExitProcess'), 0x73e2d87e);
  assert.equal(msfHash('kernel32.dll', 'LoadLibraryA'), 0x0726774c);
  assert.equal(msfHash('kernel32.dll', 'VirtualAlloc'), 0xe553a458);
  assert.equal(msfHash('ws2_32.dll', 'WSAStartup'), 0x006b8029);
  assert.equal(ALGOS.fnv1a.fn('a'), 0xe40c292c); assert.equal(ALGOS.fnv1.fn('a'), 0x050c5d7e); assert.equal(ALGOS.djb2.fn('a'), 177670);
  const d = await data('api_hashes', { target: put('hash/sc.bin', SC) }), got = d.resultats.map((r: any) => `${r.api} ${r.algorithme} ${r.nature}`);
  assert.deepEqual(got, ['kernel32.dll!LoadLibraryA metasploit instruction (x86)', 'kernel32.dll!VirtualAlloc metasploit instruction (x86)', 'ws2_32.dll!WSASocketA metasploit instruction (x86)', 'kernel32.dll!CreateProcessA crc32 donnée', 'kernel32.dll!WinExec crc32 donnée', 'kernel32.dll!ExitProcess crc32 donnée']);
  assert.ok(d.resultats.every((r: any) => r.confiance === 'forte'));
  assert.equal(d.attack, 'T1027.007 Obfuscated Files or Information: Dynamic API Resolution');
  // Binaire natif : mov ecx, imm32 ; cmp ecx, imm32 — immédiats lus dans les instructions désassemblées
  const g = put('hash/prog', elf64(62, hex('b94c772607 81f958a453e5 c3'), { syms: { main: 0 } }));
  const n = await data('api_hashes', { target: g, apply: true });
  assert.deepEqual(n.resultats.map((r: any) => [r.api, r.fonction, r.nature]), [['kernel32.dll!LoadLibraryA', 'main', 'instruction'], ['kernel32.dll!VirtualAlloc', 'main', 'instruction']]);
  assert.match(await text('disassemble', { target: g, at: 'main' }), /API par empreinte : kernel32\.dll!LoadLibraryA \(metasploit, 0x726774c\)/);
  assert.equal(await data('api_hashes', { target: put('hash/clean', elf64(62, hex('31c0c3'), { syms: { main: 0 } })) }), 'aucune empreinte d’API reconnue');
});

test('ligne de commande : booléens « --x », « --x true », « --x non », « --no-x », « --x=oui »', () => {
  const f = put('cli/sc.bin', SC), bin = join(ROOT, 'bin', 'revelix.mjs');
  for (const a of [['--all'], ['--all', 'true'], ['--all', 'non'], ['--no-all'], ['--all=oui']]) {
    const r = spawnSync(process.execPath, [bin, 'api_hashes', f, ...a, '--json'], { encoding: 'utf8', timeout: 120_000 });
    assert.equal(r.status, 0, `${a.join(' ')} : ${r.stderr}`);
    assert.equal(JSON.parse(r.stdout).data.resultats.length, 6, a.join(' '));
  }
});

test('ATT&CK : techniques des capacités, seulement sur des API qui les signent', () => {
  const none = new Set<string>();
  assert.deepEqual(attackOf('mémoire d’un autre processus', ['OpenProcess', 'ReadProcessMemory'], [], none), [], 'lire n’est pas injecter');
  assert.deepEqual(attackOf('mémoire d’un autre processus', ['OpenProcess', 'WriteProcessMemory', 'CreateRemoteThread'], [], none), ['T1055 Process Injection']);
  assert.deepEqual(attackOf('mémoire d’un autre processus', ['ptrace'], [], none), ['T1055.008 Process Injection: Ptrace System Calls']);
  assert.deepEqual(attackOf('détection de débogueur', ['IsDebuggerPresent'], [], none), [], 'appelée par la bibliothèque d’exécution MSVC');
  assert.deepEqual(attackOf('détection de débogueur', ['CheckRemoteDebuggerPresent'], [], none), ['T1622 Debugger Evasion']);
  assert.deepEqual(attackOf('clavier et souris (observation globale)', ['GetKeyState'], [], none), []);
  assert.deepEqual(attackOf('clavier et souris (observation globale)', ['SetWindowsHookExW'], [], none), ['T1056.001 Input Capture: Keylogging']);
  assert.deepEqual(attackOf('capture d’écran', ['BitBlt'], [], none), [], 'BitBlt dessine aussi dans ses propres fenêtres');
  assert.deepEqual(attackOf('capture d’écran', ['BitBlt'], [], new Set(['BitBlt', 'GetDesktopWindow'])), ['T1113 Screen Capture']);
  assert.deepEqual(attackOf('presse-papiers', ['OpenClipboard', 'SetClipboardData'], [], none), []);
  assert.deepEqual(attackOf('services Windows', ['OpenSCManagerW', 'StartServiceW'], [], none), []);
  assert.deepEqual(attackOf('services Windows', ['CreateServiceW'], [], none), ['T1543.003 Create or Modify System Process: Windows Service']);
  assert.deepEqual(attackOf('tâches planifiées', [], ['schtasks /create /tn x', '/etc/cron.d/job', '~/Library/LaunchAgents/x.plist'], none), ['T1053.005 Scheduled Task/Job: Scheduled Task', 'T1053.003 Scheduled Task/Job: Cron', 'T1543.001 Create or Modify System Process: Launch Agent']);
  assert.deepEqual(attackOf('WMI / COM', ['CoCreateInstance'], [], none), [], 'COM seul est banal');
  assert.deepEqual(attackOf('WMI / COM', ['CoCreateInstance'], ['ROOT\\CIMV2'], none), ['T1047 Windows Management Instrumentation']);
  assert.deepEqual(attackOf('HTTP (WinINet, WinHTTP, libcurl, NSURLSession)', ['InternetOpenW'], [], none), ['T1071.001 Application Layer Protocol: Web Protocols']);
  assert.deepEqual(attackOf('fils d’exécution', ['CreateThread'], [], none), []);
  assert.deepEqual(attackSummary([{ attack: ['T1112 Modify Registry', 'T1012 Query Registry'] }, { attack: ['T1012 Query Registry', 'T1053.005 Scheduled Task/Job: Scheduled Task'] }]), ['T1012 Query Registry', 'T1053.005 Scheduled Task/Job: Scheduled Task', 'T1112 Modify Registry']);
});

test('Mach-O abîmé (trouvé par le fuzz de sbom) : nombre et tailles de sections aberrants, parcours bornés, pas de boucle sans fin', () => {
  // En-tête 64 bits ; un segment __DATA de 2^48 octets qui annonce 1000 sections mais n'en contient que deux, de 2^48
  // octets chacune : pointeurs paresseux (table indirecte de 4 entrées) puis initialiseurs. Avant correction : lecture
  // de tout le fichier comme des sections, parcours pratiquement sans fin, données prises pour du code.
  const SEG = 72 + 2 * 80, hdr = Buffer.alloc(32); hdr.writeUInt32LE(0xfeedfacf, 0); hdr.writeUInt32LE(0x01000007, 4); hdr.writeUInt32LE(3, 8); hdr.writeUInt32LE(2, 12); hdr.writeUInt32LE(2, 16); hdr.writeUInt32LE(SEG + 80, 20);
  const seg = Buffer.alloc(SEG); seg.writeUInt32LE(0x19, 0); seg.writeUInt32LE(SEG, 4); seg.write('__DATA', 8); seg.writeBigUInt64LE(0x1000n, 24); seg.writeBigUInt64LE(0x1000000000000n, 32); seg.writeUInt32LE(3, 56); seg.writeUInt32LE(3, 60); seg.writeUInt32LE(1000, 64);
  for (const [k, name, type, addr] of [[0, '__la_symbol_ptr', 7, 0x1000n], [1, '__mod_init_func', 9, 0x1800n]] as const) { const o = 72 + k * 80; seg.write(name, o); seg.write('__DATA', o + 16); seg.writeBigUInt64LE(addr, o + 32); seg.writeBigUInt64LE(0xfffffffffff0n, o + 40); seg.writeUInt32LE(type, o + 64); }
  const dys = Buffer.alloc(80); dys.writeUInt32LE(0xb, 0); dys.writeUInt32LE(80, 4); dys.writeUInt32LE(32 + SEG + 80, 56); dys.writeUInt32LE(4, 60);
  const t0 = performance.now(), m = parseMacho(Buffer.concat([hdr, seg, dys, Buffer.alloc(16)]));
  assert.ok(performance.now() - t0 < 2000, 'analyse bornée');
  // La première section s'arrête où commence la suivante ; la seconde au bout du segment (toujours énorme : ses
  // initialiseurs ne sont lus que dans les octets présents)
  assert.deepEqual(m.sections.map((s) => [s.type, s.size]), [[7, 0x800], [9, 0x1000000001000 - 0x1800]]);
  assert.ok(m.warnings.some((w) => /1000 sections annoncées, 2 tiennent/.test(w)), m.warnings.join(' | '));
  assert.ok(m.warnings.some((w) => /__la_symbol_ptr : taille 0xfffffffffff0 ramenée à 0x800/.test(w)), m.warnings.join(' | '));
});
