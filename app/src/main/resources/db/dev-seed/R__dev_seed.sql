-- DEV PROFILE ONLY demo data, loaded only when Flyway runs with the "dev" profile.
-- These are documented demo credentials for a localhost-only stack, not secrets:
--   alice / alice-dev-password   (USER)
--   bob   / bob-dev-password     (USER)
--   admin / admin-dev-password   (ADMIN)
-- Idempotent: safe to re-run.

insert into app_user (username, password_hash, display_name, email, role) values
    ('alice', '{bcrypt}$2a$10$HTa1IORQq26gIA5a4mCOQOpKENBV5j0gapYt/052nOw.GrnNxblsm', 'Alice Example', 'alice@ledger.example', 'USER'),
    ('bob',   '{bcrypt}$2a$10$oY.6LNR/4HL465tcnEivXO4DnMgLWLAIekJBywuFXnsxhtIrExP0a', 'Bob Example',   'bob@ledger.example',   'USER'),
    ('admin', '{bcrypt}$2a$10$3Vii6unh6luIG9lU5/LGxuT8wrfThdNXi7xhr0QgtmW8nna8Lmb4C', 'Admin Example', 'admin@ledger.example', 'ADMIN')
on conflict (username) do nothing;

-- Demo users created before the email column existed get their address here.
update app_user set email = username || '@ledger.example'
where username in ('alice', 'bob', 'admin') and email is null;

insert into account (owner_id, name, currency, balance)
select u.id, v.name, v.currency, v.balance
from (values
          ('alice', 'Alice Checking', 'EUR', 1000.00),
          ('alice', 'Alice Savings',  'EUR', 5000.00),
          ('bob',   'Bob Checking',   'EUR', 250.00)
     ) as v(username, name, currency, balance)
join app_user u on u.username = v.username
where not exists (select 1 from account a where a.owner_id = u.id and a.name = v.name);

insert into ledger_transaction (account_id, type, amount, description)
select a.id, 'DEPOSIT', a.balance, 'Opening balance'
from account a
where a.balance > 0
  and not exists (select 1 from ledger_transaction t where t.account_id = a.id);
