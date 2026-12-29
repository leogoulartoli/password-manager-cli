# Password Manager

A zero-knowledge password manager with a command-line interface, backed by Supabase.

Your master password never leaves your machine, and the server only ever stores your
passwords as ciphertext — a full database dump, together with the service credentials, still
does not reveal a single one. Service names and usernames are **not** encrypted.

## How it works

Everything hinges on never sending the master password anywhere. It is stretched locally
with scrypt, and the resulting master key is split by HKDF into two independent secrets:

```
                    master password + email
                              |
                          scrypt  (N=2^15, r=8, p=1)
                              |
                          master key
                         /            \
                     HKDF              HKDF
                  "auth:v1"         "vault:v1"
                       |                  |
                  auth secret         vault key
                       |                  |
              sent to Supabase      stays on disk (0600)
             as the account          encrypts entries
                 password            with AES-256-GCM
```

The auth secret is what Supabase sees and hashes; it is useless for decryption. The vault
key never crosses the network. Because HKDF outputs are independent, holding one tells you
nothing about the other.

Entries are sealed with AES-256-GCM under a fresh IV and stored as
`v1.<iv>.<tag>.<ciphertext>`. GCM authenticates as well as encrypts, so a modified record
fails to decrypt instead of returning plausible garbage. Each record is also tied to its
owner and service, so the server cannot pass off one entry's password as another's.

**The consequence: if you forget your master password, your vault is unrecoverable.** There
is no reset, because there is no copy of the key anywhere but your machine.

## Repository layout

```
.
├── packages/core/               # shared by the CLI and the web UI, no Node-only APIs
│   └── src/
│       ├── crypto/              # key derivation and authenticated encryption
│       ├── password.service.ts  # vault operations
│       └── generate.ts          # password generation
├── backend/                     # the CLI
│   ├── internal/
│   │   ├── config/              # env loading, Supabase client
│   │   ├── services/            # login, logout and session checks
│   │   ├── utils/               # session storage
│   │   └── index.ts             # command definitions
│   └── ...
├── frontend/                    # Next.js web UI — scaffold only, not yet implemented
└── supabase/migrations/         # schema and row-level security policies
```

## Prerequisites

- Node.js 22 or newer (see [`.nvmrc`](.nvmrc); `nvm use` picks it up)
- A Supabase project

## Setup

**1. Install dependencies** (one install covers both workspaces):

```bash
npm install
```

**2. Create the schema.** In the Supabase dashboard open the SQL editor and run
[`supabase/migrations/0001_init.sql`](supabase/migrations/0001_init.sql). It creates the
`passwords` table and — importantly — the row-level security policies. The CLI ships the
anon key, so those policies are the only thing preventing one authenticated user from
reading another's rows.

**3. Configure credentials.** Copy the example file and fill in the values from
*Project Settings → API*:

```bash
cp .env.example .env
```

There is deliberately no encryption key to configure. Keys are derived per user.

### Upgrading from the first version

Accounts and entries from before the per-user keys do not carry over: the old version used
your master password directly as the account password, and encrypted entries with one shared
key. Save anything you still need first, because these steps delete it. Then:

1. In the SQL editor, drop the old tables: `drop table public.passwords, public.users;`.
   Check first that `public.users` belongs to this tool and not to another app.
2. Under *Authentication → Users*, delete the old account.
3. Run the migration above, then `signup` again.

## Usage

Run through the workspace script:

```bash
npm run cli -- <command>
```

Or link it once and call it directly:

```bash
npm run build -w backend && npm link -w backend
```

### Account

```bash
pass-manager signup you@example.com    # create an account
pass-manager login you@example.com     # start a session (valid 1 hour)
pass-manager whoami                    # show the current account
pass-manager logout                    # end the session on this machine
```

### Vault

```bash
pass-manager add github leo             # generate a password and store it
pass-manager add github leo 's3cret'    # store a specific password
pass-manager get github                 # print the password, nothing else
pass-manager list                       # list entries without revealing passwords
pass-manager update github              # replace with a fresh generated password
pass-manager delete github              # remove an entry (asks first; -y to skip)
```

`get` prints only the password, so it pipes cleanly:

```bash
pass-manager get github | pbcopy
```

### Offline

`generate` needs no account and no configuration:

```bash
pass-manager generate        # 20 characters
pass-manager generate 32
```

Generated passwords use `crypto.randomInt` and always contain an uppercase letter, a
lowercase letter, a digit and a symbol.

## Development

```bash
npm test           # jest, across workspaces
npm run typecheck  # tsc --noEmit
npm run lint       # eslint, type-aware
npm run format     # prettier
npm run build      # compile the CLI and build the web scaffold
npm run dev:cli    # nodemon against backend/internal
```

CI runs all of the above on every push and pull request.

The CLI uses the compiled copy of `packages/core`. The scripts in `backend/` build it first,
so `npm run cli` always runs the current code. If you linked `pass-manager`, run
`npm run build -w backend` after pulling changes.

## Security notes

What this design does protect against:

- **A breach of the database or the hosting provider.** Passwords are ciphertext, and no key
  capable of decrypting them exists server-side.
- **A curious operator.** The same holds for whoever runs the service.
- **Tampering with stored passwords.** Changing a record, or moving it to another entry,
  makes it fail to decrypt.
- **Cross-account reads.** Row-level security scopes every query to `auth.uid()`.
- **Offline guessing.** scrypt at N=2^15 makes each master-password guess expensive.

What it does not:

- **A compromised client.** The vault key is cached in `~/.password-manager/session.json`
  (mode 0600, in a 0700 directory) so that commands don't re-prompt. Anyone who can read
  that file as your user can decrypt your vault. After an hour the CLI stops accepting the
  session, but the file is only deleted the next time you run a command, so run
  `pass-manager logout` when you are done. Re-prompting for the master password on every
  command would close this at a real cost in usability; that trade-off is deliberate.
- **Metadata.** Whoever runs the database can see which services you use and under which
  usernames, and could change a username without the CLI noticing.
- **A malicious dependency.** Nothing here defends against a compromised npm package.
- **Weak master passwords.** scrypt raises the cost of guessing; it does not fix a guessable
  password.

## Status

The CLI is complete. `frontend/` is a Next.js scaffold with no application code yet — there
is no API layer, and the web UI does not talk to the vault. Treat it as a placeholder.

## License

MIT — see [LICENSE](LICENSE).
