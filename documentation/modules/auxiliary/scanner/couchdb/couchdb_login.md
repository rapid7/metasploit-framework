## Vulnerable Application

Apache CouchDB is a NoSQL database server which communicates over HTTP. This
module attempts to brute-force login credentials for CouchDB.

Authentication is tested against the CouchDB `/_session` endpoint using HTTP
Basic auth. Per the
[CouchDB documentation](https://docs.couchdb.org/en/stable/api/server/authn.html#get--_session),
a `GET /_session` request returns HTTP 200 with a non-null `userCtx.name` when
the supplied credentials are valid, and HTTP 401 when they are not. Because this
endpoint works for any authenticated user, the module correctly identifies valid
credentials for both administrators and ordinary (non-admin) users.

### Docker setup
  1. `docker run -p 5984:5984 --env COUCHDB_USER=admin --env COUCHDB_PASSWORD=password apache/couchdb:3.3.1`

  2. In another window, after startup, run the following cURL commands to finish
     initializing the single-node setup:
   ```
   $ curl -X PUT http://admin:password@localhost:5984/_users
   {"ok":true}
   $ curl -X PUT http://admin:password@localhost:5984/_replicator
   {"ok":true}
   $ curl -X PUT http://admin:password@localhost:5984/_global_changes
   {"ok":true}
   ```

  3. Create an ordinary (non-admin) user to test non-privileged login detection:
   ```
   $ curl -X PUT http://admin:password@localhost:5984/_users/org.couchdb.user:bob \
       -H "Content-Type: application/json" \
       -d '{"name":"bob","password":"bobpass","roles":[],"type":"user"}'
   {"ok":true,...}
   ```

  After running these commands you should get the following response when
  accessing http://localhost:5984/.
   ```
  {"couchdb":"Welcome","version":"3.3.1",...,"vendor":{"name":"The Apache Software Foundation"}}
   ```

## Verification Steps

  1. Install and configure CouchDB with at least one admin and, ideally, one
     ordinary user.
  2. Start msfconsole
  3. Do: `use auxiliary/scanner/couchdb/couchdb_login`
  4. Do: `set RHOSTS <target>`
  5. Do: `set USERNAME <user>` and `set PASSWORD <password>` (or supply a wordlist)
  6. Do: `run`

## Options

### TARGETURI

The base path to CouchDB. Defaults to `/`.

## Scenarios

### Successful login against CouchDB 3.5.4 with a non-admin user

  ```
  msf6 auxiliary(scanner/couchdb/couchdb_login) > set RHOSTS 127.0.0.1
  RHOSTS => 127.0.0.1
  msf6 auxiliary(scanner/couchdb/couchdb_login) > set USERNAME bob
  USERNAME => bob
  msf6 auxiliary(scanner/couchdb/couchdb_login) > set PASSWORD bobpass
  PASSWORD => bobpass
  msf6 auxiliary(scanner/couchdb/couchdb_login) > run

  [+] 127.0.0.1:5984        - Login Successful: bob:bobpass
  [*] Scanned 1 of 1 hosts (100% complete)
  [*] Auxiliary module execution completed
  ```

  Successful logins are stored as valid credentials in the database and can be
  listed with `creds`.
