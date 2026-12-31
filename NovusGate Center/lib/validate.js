const { isIP } = require('net');

// Install values end up in shell scripts and in docker compose's .env, which
// interpolates "$" and treats quotes, spaces and "#" specially. Only
// characters that are literal in both are accepted.
const SAFE_VALUE = /^[A-Za-z0-9._@%+=:,!^*~-]*$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
// A DNS name for the endpoint (RFC 1123 labels; the top label starts with a
// letter, so a mistyped address like 1.2.3 is not taken for a name).
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/i;

// DB values are also written into DATABASE_URL (postgres://user:pass@host/db),
// where @ : / ? # % would change the URL: only URL-unreserved characters.
const URL_SAFE_VALUE = /^[A-Za-z0-9._~-]*$/;

const SAFE_FIELDS = ['adminUsername', 'adminPassword'];
const DB_FIELDS = ['dbName', 'dbUser', 'dbPassword'];

// validateInstallConfig returns '' when config is usable, else the reason.
function validateInstallConfig(config) {
  for (const field of DB_FIELDS) {
    const value = config[field];
    if (value !== undefined && value !== null && !URL_SAFE_VALUE.test(String(value))) {
      return `${field} may only contain letters, digits and . _ ~ - (it is part of the database URL)`;
    }
  }
  for (const field of SAFE_FIELDS) {
    const value = config[field];
    if (value !== undefined && value !== null && !SAFE_VALUE.test(String(value))) {
      return `${field} may only contain letters, digits and . _ @ % + = : , ! ^ * ~ - (no spaces, quotes, $, # or backslashes)`;
    }
  }
  if (config.vpnIp && !IPV4.test(config.vpnIp)) {
    return 'vpnIp must be an IPv4 address';
  }
  if (config.vpnDomain && !DOMAIN.test(config.vpnDomain)) {
    return 'vpnDomain must be a domain like vpn.example.com, without http:// and port';
  }
  return '';
}

// Container names reach a shell over SSH: docker's own name syntax only
// ([a-zA-Z0-9][a-zA-Z0-9_.-]*), so nothing in one is shell syntax.
const CONTAINER_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

function validContainerName(name) {
  return typeof name === 'string' && CONTAINER_NAME.test(name);
}

// Image references (docker rmi): [registry[:port]/]path[:tag][@digest] or an
// id. The character set holds no shell syntax, and a leading letter or digit
// keeps a name from being read as an option.
const IMAGE_REF = /^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$/;

function validImageRef(name) {
  return typeof name === 'string' && IMAGE_REF.test(name);
}

// Volume names (docker volume rm): docker's own name syntax.
const VOLUME_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$/;

function validVolumeName(name) {
  return typeof name === 'string' && VOLUME_NAME.test(name);
}

// Fail2ban jail names (fail2ban-client set <jail> unbanip <ip>).
const JAIL_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

function validJailName(name) {
  return typeof name === 'string' && JAIL_NAME.test(name);
}

// An IPv4 or IPv6 address, optionally with a prefix length (Fail2ban can ban
// a network). A zone ("%eth0") is refused: a banned source never has one.
function validBannedAddress(value) {
  if (typeof value !== 'string' || value.includes('%')) return false;
  const [address, prefix, ...rest] = value.split('/');
  const version = isIP(address);
  if (version === 0 || rest.length > 0) return false;
  if (prefix === undefined) return true;
  return /^\d{1,3}$/.test(prefix) && Number(prefix) <= (version === 4 ? 32 : 128);
}

module.exports = {
  validateInstallConfig,
  validContainerName,
  validImageRef,
  validVolumeName,
  validJailName,
  validBannedAddress,
};
