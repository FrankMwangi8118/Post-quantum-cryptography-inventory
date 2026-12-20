CREATE TABLE commits (id CHAR(40) NOT NULL); -- want: sha1-length-assumption=SHA-1
CREATE TABLE users (id CHAR(64) NOT NULL);
CREATE TABLE users (role VARCHAR(40), shared_name VARCHAR(40), digits CHAR(40));
ALTER TABLE builds ADD commit_sha varchar(40) not null; -- want: sha1-length-assumption=SHA-1
