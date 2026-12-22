-- Contact email per user. Shown only to the user themself (/api/me) and to admins.
alter table app_user add column email varchar(254) unique;
