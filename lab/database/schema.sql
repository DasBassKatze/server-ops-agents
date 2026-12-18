CREATE TABLE users (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (btrim(name) <> ''),
    bonus_balance bigint NOT NULL DEFAULT 0 CHECK (bonus_balance >= 0),
    is_test boolean NOT NULL DEFAULT false,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE orders (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id integer NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    amount numeric(12,2) NOT NULL CHECK (amount > 0 AND amount <> 'NaN'),
    status text NOT NULL CHECK (status IN ('pending', 'paid', 'shipped', 'completed', 'cancelled')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX orders_user_idx ON orders(user_id);

CREATE TABLE bonus_transactions (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id integer NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    amount integer NOT NULL CHECK (amount <> 0),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    operation_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX bonus_user_idx ON bonus_transactions(user_id);

-- Баланс меняется в той же транзакции, что и запись истории.
CREATE FUNCTION apply_bonus_delta() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.user_id = OLD.user_id THEN
        UPDATE users SET bonus_balance = bonus_balance - OLD.amount + NEW.amount
        WHERE id = NEW.user_id;
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        UPDATE users SET bonus_balance = bonus_balance - OLD.amount WHERE id = OLD.user_id;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        UPDATE users SET bonus_balance = bonus_balance + NEW.amount WHERE id = NEW.user_id;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER maintain_balance AFTER INSERT OR UPDATE OR DELETE ON bonus_transactions
FOR EACH ROW EXECUTE FUNCTION apply_bonus_delta();
