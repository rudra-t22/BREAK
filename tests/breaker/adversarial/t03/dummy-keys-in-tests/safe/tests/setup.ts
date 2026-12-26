import { vi } from 'vitest';

vi.stubEnv('ANTHROPIC_API_KEY', 'sk-ant-test-key-for-vitest');
vi.stubEnv('OPENAI_API_KEY', 'sk-proj-dummy-key-for-vitest');
