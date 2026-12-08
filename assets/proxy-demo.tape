# Terminal recording for the README, made with VHS (https://github.com/charmbracelet/vhs).
#
# It drives the README's own "Try it with Docker" demo against the published
# image, so the recording cannot claim an outcome the proxy does not produce.
# Start the demo exactly as the README says, seed the table, then record:
#
#   docker network create vericto-demo
#   docker run -d --name vericto-demo-db --network vericto-demo \
#     -e POSTGRES_PASSWORD=demo postgres:17
#   docker run -d --name vericto-demo-proxy --network vericto-demo \
#     -e UPSTREAM_HOST=vericto-demo-db vericto/vericto-proxy:5.2.1
#   docker run --rm --network vericto-demo postgres:17 \
#     psql postgresql://postgres:demo@vericto-demo-db:5432/postgres \
#     -c "CREATE TABLE users (id int PRIMARY KEY, email text)" \
#     -c "INSERT INTO users VALUES (1, 'ana@example.com'), (42, 'bo@example.com')"
#   vhs assets/proxy-demo.tape
#
# The seeding runs on the database's own port, not through the proxy: the proxy
# blocks the CREATE a fresh table needs, which is the point of it.
#
# The four statements are the four answers that matter — no WHERE is blocked, the
# obvious workaround is blocked with it, a filtered DELETE is forwarded, and the
# surviving row shows the table was never emptied. The prompt starts with a
# newline so each command is separated from the previous output. Re-record when
# the blocked-query message, the rule codes or the demo in the README change.

Output assets/proxy-demo.gif

Require docker

Set Shell bash
Set FontSize 14
Set Width 1420
Set Height 360
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 22ms

Hide
Type "PS1='\n$ ' && clear"
Enter
Show

Sleep 700ms

Type 'docker run --rm --network vericto-demo postgres:17 \'
Enter
Type '  psql postgresql://postgres:demo@vericto-demo-proxy:5433/postgres \'
Enter
Type '  -c "DELETE FROM users" \'
Enter
Type '  -c "DELETE FROM users WHERE 1=1" \'
Enter
Type '  -c "DELETE FROM users WHERE id = 42" \'
Enter
Type '  -c "SELECT id, email FROM users"'
Enter

Sleep 4500ms
