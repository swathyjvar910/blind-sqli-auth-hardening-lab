const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  host: 'localhost',
  port: 3306,
  user: 'root',
  password: 'Swat@97449', // Replace with my local MySQL root password
  database: 'auth_lab_db',
  waitForConnections: true,
  connectionLimit: 10
});

module.exports = pool;