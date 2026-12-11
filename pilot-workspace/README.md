# Pilot workspace for the mpm-gateway (RCN-002).
#
# Contents: mpm_config.json only (checked in). Everything else in this
# directory (src/db, blobs, mode, persona, home) is generated locally by
# seed-pilot.sh and is gitignored. This workspace is disposable and
# synthetic: no production knowledge is ever copied into it.
#
# Seeding runs the pinned production *binary* (read-only use of the file)
# with MPM_WORKSPACE pointed here, inside a bubblewrap sandbox that hides
# /home/v/.mpm entirely. See ../../scripts/seed-pilot.sh (run from the
# project root).
