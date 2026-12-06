# New OIDC subjects for existing people

Everything a person owns in the registry (devices, certificates, app grants, home-device
shares, audit rows) hangs on `person.sub`, the OIDC `sub`. When people get new subjects, for
example because their accounts were created anew in another identity provider, their old
subjects would look deleted: the offboarding would revoke their devices, and their next login
would create a second, empty person.

`netportal replace-subjects OLD=NEW...` moves them instead:

- one transaction for all pairs: it commits only if every pair works;
- refused before anything changes: an old subject the registry does not know, a new subject it
  already has (for example because the person logged in to the portal first), a subject named
  twice, an empty one;
- per person: the row is copied under the new subject, every column that references
  `person(sub)` and the audit's actor follow, the old row goes; `absent_since` is cleared; the
  person's portal sessions end (they log in again). Devices, certificates, policies and the
  admin flag stay. The IoT controller renames the person's firewall aliases and rules at its
  next round (their names derive from the subject);
- it takes the offboarding's lock, so it is refused while a round runs. It prints, per person,
  how many devices and app grants moved.

## Cutover

The offboarding must not run between the switch of the provider and the replacement: a round
in between would find the old subjects gone (the guards and the mass-removal hold stop most
such rounds, but do not rely on them).

1. Stop the offboarding (house-infra `stacks/netaccess`):
   `docker compose stop netportal-offboard`.
2. Switch the provider and the house directory; note each person's old subject (the registry:
   `SELECT sub, username FROM person;`) and new one (the directory's `id`, the same as the new
   provider's `sub`).
3. Replace them, as the registry's owner role (the `netportal-init-db` service has its URL):

   ```sh
   docker compose run --rm --no-deps netportal-init-db replace-subjects \
       OLD1=NEW1 OLD2=NEW2 OLD3=NEW3
   ```

   On an error nothing has changed; fix the pair and run it again. If a person logged in to
   the portal before this step, the registry holds an empty row under the new subject; remove
   it first (`DELETE FROM person WHERE sub = 'NEW' AND NOT EXISTS (SELECT 1 FROM device WHERE
   owner = 'NEW')`) and run the command again.
4. Start the offboarding again: `docker compose start netportal-offboard`. Its first round
   should report nobody pending (`job.offboarding`'s cursor, or the log).

Wi-Fi itself is not interrupted: FreeRADIUS decides by certificate and device, not by subject.
