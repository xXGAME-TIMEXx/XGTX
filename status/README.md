# Static status-page candidate

`index.html` is dependency-free and may be served from a static HTTPS host. It checks the public indexer from the visitor's browser and links to scheduled GitHub Actions history.

It deliberately does not claim that a reachable endpoint proves chain freshness, connectivity, finality, redundancy, wallet safety, or decentralization. Browser CORS or network policy can make the direct check fail even when the endpoint is reachable; scheduled monitoring remains separate evidence.

Before deployment, select the final HTTPS URL, verify mobile and desktop accessibility, confirm the health endpoint's CORS policy, assign an incident owner/contact path, and record an outage/recovery rehearsal. Do not add wallet login, signing, recovery-word, password, or private-key fields.
