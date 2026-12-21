-- Bind the OIDC state transaction to the browser that initiated login.
ALTER TABLE oidc_login_states
    ADD COLUMN IF NOT EXISTS browser_binding_hash TEXT;

COMMENT ON COLUMN oidc_login_states.browser_binding_hash IS
    'SHA-256 hash of a short-lived HttpOnly browser transaction cookie; prevents login CSRF and callback swapping.';
