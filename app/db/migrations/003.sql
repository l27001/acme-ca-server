
alter table authorizations alter column domain type text;
alter table authorizations add column identifier_type text not null default 'dns';
