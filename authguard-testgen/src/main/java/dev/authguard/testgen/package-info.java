/**
 * AuthGuard's authorization test generator. It reads the endpoints an application actually
 * serves, reads a small YAML policy that says which persona (user A, user B, admin, anonymous)
 * should be allowed, denied or asked to authenticate, and turns every endpoint and persona into
 * an HTTP check against a running instance on localhost.
 */
package dev.authguard.testgen;
