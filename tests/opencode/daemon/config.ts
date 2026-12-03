import { config as coding } from "../coding-profile/candidate-6/config"

// Real daemon preflight can consume the schema worker's finite budget. Use the
// stock provider deadlines, not the native fake-model server's five-second cap.
export const config = structuredClone(coding)
Object.assign(config.providers.teeport.settings, {
  headerTimeout: 240000, chunkTimeout: 30000, timeout: 270000,
})
