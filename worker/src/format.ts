// Envelope format spoken by this Worker bundle. Dependency-free so the deploy
// tools can import it and build.mjs can copy it into bundle.json ("envelope"),
// which legatto-intake keygen and legatto-worker-deploy compare with their own.
export const ENVELOPE_FORMAT = 'LGF2';
