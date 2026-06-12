# Omniauth::BankidCz

OmniAuth strategy for Czech [BankID](https://bankid.cz).

## Installation

Install the gem and add to the application's Gemfile by executing:

```bash
bundle add omniauth-bankid_cz
```

If bundler is not being used to manage dependencies, install the gem by executing:

```bash
gem install omniauth-bankid_cz
```

## Usage

Register the strategy in your Rack or Rails middleware:

```ruby
Rails.application.config.middleware.use OmniAuth::Builder do
  provider :bankid_cz,
           client_id: ENV.fetch("BANKID_CLIENT_ID"),
           client_secret: ENV.fetch("BANKID_CLIENT_SECRET")
end
```

By default the strategy uses `https://oidc.sandbox.bankid.cz` unless
`RAILS_ENV` or `APP_ENV` is `production`, in which case it uses
`https://oidc.bankid.cz`. You can override this with `site:`.

The strategy implements Authorization Code flow with PKCE (`S256`) and
authenticates `/token` requests with `client_secret_jwt`:

```ruby
provider :bankid_cz,
         client_id: "...",
         client_secret: "...",
         scope: "openid offline_access",
         site: "https://oidc.sandbox.bankid.cz"
```

The callback auth hash uses the validated `id_token` as the identity source.
It does not call BankID userinfo, profile, signing, token-info, or other
out-of-scope APIs.

```ruby
auth = request.env["omniauth.auth"]
auth.provider                 # "bankid_cz"
auth.uid                      # id_token "sub" claim
auth.credentials.token        # access_token
auth.credentials.refresh_token
auth.credentials.id_token
auth.extra.raw_info           # validated id_token claims
auth.extra.state              # validated authentication request state
```

For logout, redirect the user-agent to the BankID logout URL:

```ruby
session[:bankid_id_token] = auth.credentials.id_token
session[:bankid_auth_state] = auth.extra.state

redirect_to OmniAuth::Strategies::BankidCz.logout_url(
  id_token_hint: session[:bankid_id_token],
  post_logout_redirect_uri: root_url,
  state: session[:bankid_auth_state]
), allow_other_host: true
```

`id_token` signatures are verified against BankID JWKS
(`/.well-known/jwks`). The default issuer is the selected site with a trailing
slash, for example `https://oidc.sandbox.bankid.cz/`.

## Development

After checking out the repo, run `bin/setup` to install dependencies. Then, run `rake test` to run the tests. You can also run `bin/console` for an interactive prompt that will allow you to experiment.

To install this gem onto your local machine, run `bundle exec rake install`. To release a new version, update the version number in `version.rb`, and then run `bundle exec rake release`, which will create a git tag for the version, push git commits and the created tag, and push the `.gem` file to [rubygems.org](https://rubygems.org).

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/wbtcb/omniauth-bankid_cz.

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).
