# Rakomi.Sdk

The Rakomi SDK for .NET. This is an early release: today it brings in the
[`Rakomi`](https://www.nuget.org/packages/Rakomi) package, which provides OpenID Connect discovery
(`RakomiDiscovery.DiscoverAsync`). Further parts of the SDK will ship in later versions of this package.

```sh
dotnet add package Rakomi.Sdk
```

```csharp
using Rakomi;

RakomiDiscoveryResult result = await RakomiDiscovery.DiscoverAsync(new Uri("https://api.rakomi.com/t/tn_…"));
Console.WriteLine(result.Metadata.Issuer);
```

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

License: MIT.
