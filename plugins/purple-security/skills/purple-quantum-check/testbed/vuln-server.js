// Deliberately weak TLS site for testing the probe. Never deploy.
// Chain: P-384 root -> P-256 intermediate (CA) -> RSA-2048 leaf. TLS 1.0, static RSA, CBC-SHA1 and ML-KEM all on.
// Keys are generated at start-up inside the container, so no key is ever committed.
const tls = require('tls'), fs = require('fs'), os = require('os'), path = require('path');
const { execFileSync } = require('child_process');
const HOST = process.env.VULN_HOST || 'vuln.example.com';
const d = fs.mkdtempSync(path.join(os.tmpdir(), 'pki-'));
const sh = (...a) => execFileSync('openssl', a, { cwd: d, stdio: 'pipe' });
fs.writeFileSync(path.join(d, 'ca.cnf'), 'basicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign,cRLSign\n');
fs.writeFileSync(path.join(d, 'leaf.cnf'), `subjectAltName=DNS:${HOST}\nbasicConstraints=CA:FALSE\n`);
sh('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'root.key');
sh('req', '-new', '-x509', '-key', 'root.key', '-sha384', '-days', '30', '-subj', '/CN=Test Root P384', '-addext', 'basicConstraints=critical,CA:TRUE', '-out', 'root.crt');
sh('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'int.key');
sh('req', '-new', '-key', 'int.key', '-subj', '/CN=Test Intermediate P256', '-out', 'int.csr');
sh('x509', '-req', '-in', 'int.csr', '-CA', 'root.crt', '-CAkey', 'root.key', '-CAcreateserial', '-days', '30', '-sha384', '-extfile', 'ca.cnf', '-out', 'int.crt');
sh('genrsa', '-out', 'leaf.key', '2048');
sh('req', '-new', '-key', 'leaf.key', '-subj', `/CN=${HOST}`, '-out', 'leaf.csr');
sh('x509', '-req', '-in', 'leaf.csr', '-CA', 'int.crt', '-CAkey', 'int.key', '-CAcreateserial', '-days', '30', '-sha256', '-extfile', 'leaf.cnf', '-out', 'leaf.crt');
const rd = f => fs.readFileSync(path.join(d, f));
const server = tls.createServer({
  key: rd('leaf.key'), cert: Buffer.concat([rd('leaf.crt'), rd('int.crt')]),
  minVersion: 'TLSv1', ciphers: 'ALL:kRSA:3DES:@SECLEVEL=0',
  ecdhCurve: 'X25519MLKEM768:X25519:prime256v1:secp384r1',
}, s => {
  s.on('error', () => {});
  s.once('data', () => s.end('HTTP/1.1 200 OK\r\nServer: vulnsite\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'));
});
server.on('tlsClientError', () => {});
server.listen(8443, () => console.log(`vulnsite ${HOST} on :8443`));
