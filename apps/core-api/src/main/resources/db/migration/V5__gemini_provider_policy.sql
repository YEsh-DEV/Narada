ALTER TABLE model_policies
    DROP CONSTRAINT IF EXISTS model_policies_provider_check;

ALTER TABLE model_policies
    ADD CONSTRAINT model_policies_provider_check
        CHECK (provider IN ('none', 'ollama', 'openai', 'gemini'));
