# Rakomi for .NET

.NET packages for [Rakomi](https://rakomi.com).

| Package | What it does |
|---|---|
| [`Rakomi`](src/Rakomi/README.md) | RFC 8414 and OpenID Connect discovery: fetches and validates the metadata and JSON Web Key Set of a Rakomi issuer. |
| [`Rakomi.Sdk`](src/Rakomi.Sdk/README.md) | The Rakomi SDK. Early release: it currently brings in `Rakomi`. |

Both target .NET 8 and later.

```sh
dotnet add package Rakomi
```

```csharp
using Rakomi;

RakomiDiscoveryResult result = await RakomiDiscovery.DiscoverAsync(new Uri("https://api.rakomi.com/t/tn_…"));
Console.WriteLine(result.Metadata.TokenEndpoint);
```

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

## Build

```sh
dotnet test
dotnet pack -c Release -o dist
```

The SDK version is pinned in `global.json`.

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
