import { FileStore, defaultHome } from "@zknight/sdk/relay";

/**
 * The CLI's files: $ZKNIGHT_HOME, else $XDG_CONFIG_HOME/zknight, else ~/.config/zknight. The folder is created with
 * mode 700 and every file with mode 600: the wallet holds spendable tokens, and the config an API key and the CLI's
 * session. The SDK uses the same folder by default.
 */
export const home = defaultHome;

/** The folder as a store, read when called, so a ZKNIGHT_HOME set later still applies. */
export const files = () => new FileStore(home());
