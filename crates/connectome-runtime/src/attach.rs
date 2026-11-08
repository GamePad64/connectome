//! Attach mode: ride a running daemon's discovery IPC instead of
//! running the backends in-process. The client lands with the IPC
//! task (plan Task 11); until then nothing answers the daemon probe,
//! so `Attach` refuses at build and `Auto` falls back to embed —
//! which is exactly what the Task 5 tests pin.
