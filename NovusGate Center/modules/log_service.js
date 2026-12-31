const { Client } = require('ssh2');
const { sshConfig, sshError } = require('../lib/ssh');

class LogService {
  constructor() {
    this.activeStreams = new Map();
  }

  // The same connection settings as everywhere else (lib/ssh.js): the key
  // passphrase and the host key check included.
  createConnection(server) {
    return new Promise((resolve, reject) => {
      const conn = new Client();
      const config = sshConfig(server);
      conn.on('ready', () => resolve(conn));
      conn.on('error', (err) => reject(sshError(config, err)));
      conn.connect(config);
    });
  }

  async streamContainerLogs(server, container, req, res) {
    let conn;
    try {
      conn = await this.createConnection(server);
      
      // SSE Headers
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no' // Nginx support if needed
      });

      // Send initial message
      res.write(`data: ${JSON.stringify({ text: `Starting log stream for ${container}...\n` })}\n\n`);

      // Run docker logs -f
      // -f: follow (stream)
      // --tail 50: show last 50 lines first
      // -t: show timestamps
      const cmd = `docker logs -f --tail 50 -t ${container}`;
      
      conn.exec(cmd, (err, stream) => {
        if (err) {
          res.write(`data: ${JSON.stringify({ error: err.message })}\n\n`);
          conn.end();
          return;
        }

        // Handle stream data
        stream.on('data', (data) => {
          // Docker logs can be binary stream multiplexed (stdout/stderr).
          // SSH stream returns raw data.
          // We wrap it in a JSON structure for the frontend 'streamResponse' handler (or similar)
          const lines = data.toString().split('\n');
          for (const line of lines) {
            if (line.trim()) {
              res.write(`data: ${JSON.stringify({ text: line + '\n' })}\n\n`);
            }
          }
        });

        stream.stderr.on('data', (data) => {
          const lines = data.toString().split('\n');
          for (const line of lines) {
            if (line.trim()) {
              res.write(`data: ${JSON.stringify({ text: line + '\n' })}\n\n`);
            }
          }
        });

        stream.on('close', (code, signal) => {
          res.write(`data: ${JSON.stringify({ done: true, success: code === 0 })}\n\n`);
          conn.end();
          res.end();
        });
        
        // Clean up connection on client disconnect
        req.on('close', () => {
           console.log('Client closed log stream');
           conn.end(); // Kill SSH connection, which kills docker logs command
        });
      });

    } catch (err) {
      // If headers not sent yet
      if (!res.headersSent) {
        res.status(500).json({ error: err.message });
      } else {
        res.write(`data: ${JSON.stringify({ error: err.message })}\n\n`);
        res.end();
      }
      if (conn) conn.end();
    }
  }
}

module.exports = new LogService();
