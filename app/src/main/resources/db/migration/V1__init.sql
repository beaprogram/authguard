-- ledger-api schema. Hibernate only validates it (ddl-auto=validate); Flyway owns it.

create table app_user (
    id            bigint generated always as identity primary key,
    username      varchar(64)  not null unique,
    password_hash varchar(100) not null,
    display_name  varchar(100) not null,
    role          varchar(16)  not null check (role in ('USER', 'ADMIN')),
    created_at    timestamptz  not null default now()
);

create table account (
    id         bigint generated always as identity primary key,
    owner_id   bigint         not null references app_user (id),
    name       varchar(100)   not null,
    currency   varchar(3)     not null check (currency ~ '^[A-Z]{3}$'),
    -- The database refuses overdrafts even if application code has a bug.
    balance    numeric(19, 2) not null default 0 check (balance >= 0),
    created_at timestamptz    not null default now()
);

create index account_owner_idx on account (owner_id);

create table ledger_transaction (
    id                      bigint generated always as identity primary key,
    account_id              bigint         not null references account (id),
    type                    varchar(16)    not null
        check (type in ('DEPOSIT', 'WITHDRAWAL', 'TRANSFER_IN', 'TRANSFER_OUT')),
    amount                  numeric(19, 2) not null check (amount > 0),
    description             varchar(200),
    counterparty_account_id bigint references account (id),
    created_at              timestamptz    not null default now()
);

create index ledger_transaction_account_idx on ledger_transaction (account_id, created_at desc);
