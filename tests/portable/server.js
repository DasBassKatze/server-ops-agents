const http = require("node:http");
const {Pool} = require("pg");
const db = new Pool({host: "/run/postgresql", database: "club", user: "rewards_app"});
const [,port] = /^--listen=127\.0\.0\.1:(\d+)$/.exec(process.argv[2]);
http.createServer(async (req, res) => {
  try {
    const {rows} = await db.query("SELECT count(*) AS members, sum(reward_points) AS points FROM rewards.members");
    res.writeHead(200, {"Content-Type": "application/json"});
    res.end(JSON.stringify(rows[0]));
  } catch {
    res.writeHead(503);
    res.end();
  }
}).listen(Number(port), "127.0.0.1");
