#!/usr/bin/env node
import { confirm, password as passwordPrompt } from "@inquirer/prompts";
import {
  DEFAULT_PASSWORD_LENGTH,
  DuplicateEntryError,
  PasswordService,
  generatePassword,
} from "@password-manager/core";
import { Command } from "commander";
import { getSupabase } from "./config/supabase";
import { AuthService } from "./services/auth.service";
import { SessionManager } from "./utils/session.util";

const program = new Command();

// Created on use, so `generate` and `--help` work without a .env file.
const passwords = () => new PasswordService(getSupabase());

program
  .name("pass-manager")
  .description("Password Manager CLI")
  .version("2.0.0")
  .showHelpAfterError()
  .allowExcessArguments(false) // only applies to commands added after this
  .hook("preAction", (_program, command) => {
    // Node 18 has no global `crypto`. Logout works without it, and must always be possible.
    if (globalThis.crypto || command.name() === "logout") return;
    throw new Error(`This tool needs Node.js 22 or newer, but this is ${process.version}.`);
  });

program
  .command("signup")
  .description("Create a new account")
  .argument("<email>", "email address")
  .action(async (email: string) => {
    const masterPassword = await passwordPrompt({
      message: "Create your master password:",
      mask: true,
      validate: (value) => value.length >= 12 || "Use at least 12 characters",
    });

    const confirmation = await passwordPrompt({
      message: "Confirm your master password:",
      mask: true,
    });

    if (masterPassword !== confirmation) {
      throw new Error("Passwords do not match");
    }

    await AuthService.signUp(email, masterPassword);

    console.log("Account created. Check your inbox if email confirmation is enabled.");
    console.log(
      "\nYour master password is never sent to the server and cannot be reset.\n" +
        "If you lose it, your vault is unrecoverable."
    );
  });

program
  .command("login")
  .description("Log in to your account")
  .argument("<email>", "email address")
  .action(async (email: string) => {
    const masterPassword = await passwordPrompt({
      message: "Enter your master password:",
      mask: true,
    });

    await AuthService.signIn(email, masterPassword);
    console.log(`Logged in as ${email}.`);
  });

program
  .command("logout")
  .description("Log out on this machine")
  .action(async () => {
    await AuthService.signOut();
    console.log("Logged out.");
  });

program
  .command("whoami")
  .description("Show the currently logged-in account")
  .action(async () => {
    const { user } = await AuthService.requireSession();
    console.log(user.email);
    console.log(`Session file: ${SessionManager.path}`);
  });

function chooseSecret(supplied?: string): string {
  // An unset shell variable arrives as "" and would overwrite the saved password.
  if (supplied === "") throw new Error("The password must not be empty");
  return supplied ?? generatePassword();
}

program
  .command("add")
  .description("Add a new password (generates one when omitted)")
  .argument("<service>", "service name")
  .argument("<username>", "username")
  .argument("[password]", "password; generated if not supplied")
  .action(async (service: string, username: string, supplied?: string) => {
    const { user, vaultKey } = await AuthService.requireSession();

    const secret = chooseSecret(supplied);
    try {
      await passwords().add(user.id, vaultKey, service, username, secret);
    } catch (error) {
      if (!(error instanceof DuplicateEntryError)) throw error;
      throw new Error(`${error.message} Use \`update\` to change it.`);
    }

    console.log(`Saved ${username}@${service}.`);
    if (!supplied) {
      console.log(`Generated password: ${secret}`);
    }
  });

program
  .command("get")
  .description("Retrieve a stored password")
  .argument("<service>", "service name")
  .action(async (service: string) => {
    const { user, vaultKey } = await AuthService.requireSession();

    const entry = await passwords().get(user.id, vaultKey, service);
    if (!entry) throw new Error(`No entry found for "${service}"`);

    console.log(entry.password);
  });

program
  .command("list")
  .description("List stored entries (does not reveal passwords)")
  .action(async () => {
    const { user } = await AuthService.requireSession();

    const entries = await passwords().list(user.id);
    if (entries.length === 0) {
      console.log("No entries yet. Add one with `pass-manager add <service> <username>`.");
      return;
    }

    console.table(
      entries.map((entry) => ({
        service: entry.service,
        username: entry.username,
        updated: entry.updated_at.slice(0, 10),
      }))
    );
  });

program
  .command("update")
  .description("Replace the password for a service")
  .argument("<service>", "service name")
  .argument("[password]", "new password; generated if not supplied")
  .action(async (service: string, supplied?: string) => {
    const { user, vaultKey } = await AuthService.requireSession();

    const secret = chooseSecret(supplied);
    const entry = await passwords().update(user.id, vaultKey, service, secret);
    if (!entry) throw new Error(`No entry found for "${service}"`);

    console.log(`Updated ${service}.`);
    if (!supplied) {
      console.log(`Generated password: ${secret}`);
    }
  });

program
  .command("delete")
  .description("Delete a stored entry")
  .argument("<service>", "service name")
  .option("-y, --yes", "skip the confirmation prompt")
  .action(async (service: string, options: { yes?: boolean }) => {
    const { user } = await AuthService.requireSession();

    if (!options.yes) {
      const confirmed = await confirm({
        message: `Delete the entry for "${service}"?`,
        default: false,
      });
      if (!confirmed) {
        console.log("Cancelled.");
        return;
      }
    }

    const removed = await passwords().remove(user.id, service);
    if (removed === 0) throw new Error(`No entry found for "${service}"`);

    console.log(`Deleted ${service}.`);
  });

program
  .command("generate")
  .description("Generate a password without storing it")
  .argument("[length]", "length of the password", String(DEFAULT_PASSWORD_LENGTH))
  .action((length: string) => {
    const parsed = Number(length);
    if (!Number.isInteger(parsed)) {
      throw new Error(`Invalid length "${length}"`);
    }
    console.log(generatePassword(parsed));
  });

program.parseAsync(process.argv).catch((error: unknown) => {
  // Pressing Ctrl-C at a prompt is not an error.
  if (error instanceof Error && error.name === "ExitPromptError") {
    process.exit(130);
  }

  console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
