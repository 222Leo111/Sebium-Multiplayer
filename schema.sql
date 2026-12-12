-- Rec Room Revival online database (Cloudflare D1). Safe to run more than once.
CREATE TABLE IF NOT EXISTS accounts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,      -- lower case, used to log in
  display TEXT NOT NULL,              -- as typed, shown to other players
  pass TEXT NOT NULL,                 -- SHA-256(salt:key) of the key the game derived from the password
  salt TEXT NOT NULL,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS saves(
  uid INTEGER PRIMARY KEY,
  data TEXT NOT NULL,                 -- the whole game save (JSON)
  dorm TEXT,                          -- just the dorm layout (furniture, paint) so friends can visit it
  version INTEGER NOT NULL DEFAULT 1,
  updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS friends(
  a INTEGER NOT NULL,                 -- who sent the request
  b INTEGER NOT NULL,                 -- who received it
  status TEXT NOT NULL,               -- 'pending' or 'accepted'
  created INTEGER NOT NULL,
  PRIMARY KEY(a,b)
);
CREATE INDEX IF NOT EXISTS friends_b ON friends(b);
CREATE TABLE IF NOT EXISTS invites(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  frm INTEGER NOT NULL,
  too INTEGER NOT NULL,
  room TEXT NOT NULL,                 -- 'dorm:<owner id>' or 'pub:<instance number>'
  created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS invites_too ON invites(too);
