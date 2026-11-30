// Decommissioned. Answers every request with 410 Gone. Logs nothing.
require('http').createServer((req, res) => { res.writeHead(410, { 'Content-Type': 'text/plain' }); res.end('Gone'); }).listen(process.env.PORT || 3000);
