#!/bin/bash
# Deploys the Toolsian GLP-1 Tracker API to the Cloudflare account you are logged in to.
# Run once: bash deploy.sh   (it is safe to run again; it reuses the database and keys)
set -e
cd "$(dirname "$0")"
WR="npx --yes wrangler@4"
$WR whoami >/dev/null 2>&1 || $WR login
if grep -q REPLACE_WITH_D1_ID wrangler.toml; then
  ID=$($WR d1 list --json | node -e 'const l=JSON.parse(require("fs").readFileSync(0));const d=l.find(x=>x.name==="toolsian-glp1");if(d)console.log(d.uuid)')
  if [ -z "$ID" ]; then
    ID=$($WR d1 create toolsian-glp1 2>&1 | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
  fi
  sed -i.bak "s/REPLACE_WITH_D1_ID/$ID/" wrangler.toml && rm -f wrangler.toml.bak
fi
$WR d1 execute toolsian-glp1 --remote --file=schema.sql -y
if ! $WR secret list 2>/dev/null | grep -q VAPID_PRIVATE; then
  KEYS=$(node -e '(async()=>{const k=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign"]);const j=await crypto.subtle.exportKey("jwk",k.privateKey);const raw=Buffer.from(await crypto.subtle.exportKey("raw",k.publicKey));console.log(raw.toString("base64url")+" "+j.d)})()')
  PUB=${KEYS% *}; PRIV=${KEYS#* }
  $WR deploy
  echo "$PUB" | $WR secret put VAPID_PUBLIC
  echo "$PRIV" | $WR secret put VAPID_PRIVATE
fi
$WR deploy 2>&1 | tee /tmp/toolsian-deploy.log
URL=$(grep -oE 'https://[a-z0-9.-]+\.workers\.dev' /tmp/toolsian-deploy.log | head -1)
echo "API URL: $URL"
curl -s "$URL/v1/push/key" && echo
