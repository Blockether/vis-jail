# vis-jail guidance

- Use pure C. No Python or JVM runtime dependency.
- Keep exported C signatures and result semantics. Increment the ABI version for an incompatible change.
- Describe each platform's capability profile. Do not claim parity.
- Refuse a policy with an unsupported field. Do not remove the field and start the process.
- Test the release archive after extraction. Keep the Windows DLL and UI helper together.
