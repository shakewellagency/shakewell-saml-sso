<?php
/**
 * Assertion consumer.
 *
 * @package Shakewell\SamlSso
 */

namespace Shakewell\SamlSso;

use OneLogin\Saml2\Auth;
use OneLogin\Saml2\Utils;

defined( 'ABSPATH' ) || exit;

/**
 * Turns a SAML response from the identity provider into a WordPress user, or refuses it.
 * The signature, audience, destination, timing and InResponseTo checks are the library's (strict mode);
 * this class adds the request binding, replay store, tighter clock, user matching and roles.
 */
final class Acs {

	private const SEEN         = 'shakewell_saml_sso_seen_';
	private const MAX_RESPONSE = 524288;

	/** Cookie name prefix. One cookie per sign-in, so a second tab does not spoil the first. */
	public const BIND_COOKIE = 'shakewell_saml_sso_bind_';

	/** Capabilities that make a role an administrator in practice. A new user is never given a role that holds one. */
	private const ADMIN_CAPS = array( 'manage_options', 'promote_users', 'edit_users', 'create_users', 'delete_users', 'install_plugins', 'edit_plugins', 'activate_plugins', 'update_plugins', 'delete_plugins', 'upload_plugins', 'edit_themes', 'install_themes', 'switch_themes', 'edit_theme_options', 'update_core', 'unfiltered_upload' );

	public const META_ID    = 'shakewell_saml_sso_id';
	public const META_NAME  = 'shakewell_saml_sso_name_id';
	public const META_INDEX = 'shakewell_saml_sso_session_index';

	/**
	 * Pins the host, scheme and port the library checks against.
	 *
	 * @param Config $config Settings.
	 */
	public function __construct( private Config $config ) {
		// Never derive the host, scheme or port from the request: it is client-controlled.
		$u = wp_parse_url( $config->base_url() );
		Utils::setSelfProtocol( $u['scheme'] ?? 'https' );
		Utils::setSelfHost( $u['host'] ?? '' );
		Utils::setSelfPort( $u['port'] ?? ( 'https' === ( $u['scheme'] ?? 'https' ) ? 443 : 80 ) );
	}

	/**
	 * Sets a short-lived cookie for the sign-in flow. HTTP-only; SameSite=None where the site is on https, because the
	 * identity provider's answer is a cross-site POST that a Lax cookie would not travel with.
	 *
	 * @param string $name  Cookie name.
	 * @param string $value Value, or '' to clear it.
	 * @param int    $ttl   Seconds to live.
	 * @param bool   $secure Whether the site (its configured base URL) is on https.
	 * @param string $same  SameSite for https sites ('None' for a cross-site POST, 'Lax' for a plain redirect back).
	 */
	public static function cookie( string $name, string $value, int $ttl, bool $secure, string $same = 'None' ): void {
		if ( '' === $value ) {
			unset( $_COOKIE[ $name ] );
		} else {
			$_COOKIE[ $name ] = $value;
		}
		if ( headers_sent() ) {
			return;
		}
		setcookie(
			$name,
			$value,
			array(
				'expires'  => '' === $value ? 1 : time() + $ttl,
				'path'     => '/',
				'secure'   => $secure,
				'httponly' => true,
				'samesite' => $secure ? $same : 'Lax', // SameSite=None needs Secure.
			)
		);
	}

	/** Whether the site is on https, by its configured base URL (the one the identity provider is registered against). */
	public function secure(): bool {
		return str_starts_with( $this->config->base_url(), 'https://' );
	}

	/**
	 * Name of the cookie that ties one sign-in to its browser. The request id comes back from the browser, so it is hashed.
	 * On https the name carries the __Host- prefix, so a sibling subdomain cannot plant it.
	 *
	 * @param string $request_id Request id.
	 * @param bool   $secure     Whether the site (its configured base URL) is on https. Path is always /, and no Domain is set, as __Host- requires.
	 */
	public static function bind_name( string $request_id, bool $secure ): string {
		return ( $secure ? '__Host-' : '' ) . self::BIND_COOKIE . substr( hash( 'sha256', $request_id ), 0, 16 );
	}

	/**
	 * Cookie value for a request id: a keyed hash, so only this site can have issued it. Nothing is stored on the
	 * server, so a request for the login page costs no database write.
	 *
	 * @param string $request_id Request id.
	 */
	public static function bind_value( string $request_id ): string {
		return hash_hmac( 'sha256', $request_id, wp_salt( 'auth' ) );
	}

	/**
	 * URL that sends the browser to the identity provider. The request id is tied to this browser by a cookie, so only
	 * our own requests are answered, and only in the browser that made them. The site must be on https: the answer is
	 * a cross-site POST, and a browser sends the cookie with it only when it is SameSite=None; Secure.
	 *
	 * @param string $relay_state Where to go after sign-in.
	 */
	public function login_url( string $relay_state ): string {
		$auth = new Auth( $this->config->settings() );
		$url  = $auth->login( $relay_state, array(), false, false, true );
		$id   = $auth->getLastRequestID();
		// Abandoned sign-ins leave a cookie each; past a handful, start again so the request headers cannot grow without end.
		$old = array_filter( array_keys( $_COOKIE ), fn( $k ) => str_contains( (string) $k, self::BIND_COOKIE ) );
		if ( count( $old ) >= 5 ) {
			foreach ( $old as $k ) {
				self::cookie( (string) $k, '', 0, $this->secure() );
			}
		}
		self::cookie( self::bind_name( $id, $this->secure() ), self::bind_value( $id ), 600, $this->secure() );
		return $url;
	}

	/**
	 * Validates a response and returns the user to sign in.
	 *
	 * @param string $saml_response     Base64 response as posted.
	 * @param string $relay_state       Relay state as posted.
	 * @param string $fallback_redirect Used when the relay state is not acceptable.
	 * @return array{user: \WP_User, redirect: string, nameId: string, sessionIndex: ?string}
	 * @throws Refused When the response must not sign anyone in.
	 */
	public function consume( string $saml_response, string $relay_state, string $fallback_redirect ): array {
		if ( '' === $saml_response || strlen( $saml_response ) > self::MAX_RESPONSE ) {
			throw new Refused( 'malformed response' );
		}
		$request_id = $this->in_response_to( $saml_response );
		$name       = '' === $request_id ? '' : self::bind_name( $request_id, $this->secure() );
		$cookie     = '' !== $name && isset( $_COOKIE[ $name ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ) : '';
		if ( '' !== $name ) {
			self::cookie( $name, '', 0, $this->secure() );
		}
		// A response to a request we did not make, or one this browser did not start (login CSRF), has no valid cookie. A response is used once: its assertion id is remembered below.
		if ( '' === $cookie || ! hash_equals( self::bind_value( $request_id ), $cookie ) ) {
			throw new Refused( 'response to a sign-in this browser did not start (no valid cookie; the site must be on https)' );
		}

		$_POST['SAMLResponse'] = $saml_response; // The library reads it from here; it is validated and signature-checked below.
		$auth                  = new Auth( $this->config->settings() );
		$auth->processResponse( $request_id );
		if ( $auth->getErrors() || ! $auth->isAuthenticated() ) {
			throw new Refused( 'response rejected: ' . implode( ',', $auth->getErrors() ) . ' ' . $auth->getLastErrorReason() ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- the reason goes to the log, never to a page.
		}
		$this->check_window( $auth );
		$this->remember_assertion( $auth );

		$name_id = (string) $auth->getNameId();
		$user    = $this->resolve_user( $name_id, $auth->getAttributes() );
		$hosts   = $this->config->allowed_hosts();
		$base    = $this->config->base_url();
		$to      = Redirect::safe( $relay_state, $hosts, $base, $fallback_redirect );
		// The site's own rules, as for a password sign-in (for example, authors to a site manager). Checked again: a filter is not trusted with the host.
		$to = Redirect::safe( (string) apply_filters( 'login_redirect', $to, $relay_state, $user ), $hosts, $base, $to ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own sign-in hook.
		return array(
			'user'         => $user,
			'redirect'     => $to,
			'nameId'       => $name_id,
			'sessionIndex' => $auth->getSessionIndex(),
		);
	}

	/**
	 * The InResponseTo of the response element, read from XML that refuses DOCTYPE.
	 *
	 * @param string $b64 Base64 response.
	 */
	private function in_response_to( string $b64 ): string {
		$xml = base64_decode( $b64, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- decoding a SAML message, not obfuscated code.
		if ( false === $xml ) {
			return '';
		}
		try {
			$doc = Utils::loadXML( new \DOMDocument(), $xml );
		} catch ( \Throwable $e ) {
			return '';
		}
		// phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- DOM API.
		return $doc instanceof \DOMDocument ? (string) $doc->documentElement?->getAttribute( 'InResponseTo' ) : '';
	}

	/**
	 * The library allows 180 s of clock drift; this keeps it to CLOCK_SKEW.
	 *
	 * @param Auth $auth Validated response.
	 * @throws Refused When the assertion is outside its window.
	 */
	private function check_window( Auth $auth ): void {
		$now = time();
		$noa = $auth->getLastAssertionNotOnOrAfter();
		if ( null === $noa || $noa + Config::CLOCK_SKEW <= $now ) {
			throw new Refused( 'assertion expired' );
		}
		$dom = new \DOMDocument();
		$dom->loadXML( (string) $auth->getLastResponseXML(), LIBXML_NONET );
		$xp = new \DOMXPath( $dom );
		$xp->registerNamespace( 's', 'urn:oasis:names:tc:SAML:2.0:assertion' );
		foreach ( $xp->query( '//s:Assertion/s:Conditions/@NotBefore' ) as $nb ) {
			if ( strtotime( $nb->value ) > $now + Config::CLOCK_SKEW ) {
				throw new Refused( 'assertion not yet valid' );
			}
		}
	}

	/**
	 * Each assertion id works once, until it would have expired anyway.
	 *
	 * @param Auth $auth Validated response.
	 * @throws Refused When the assertion was used before.
	 */
	private function remember_assertion( Auth $auth ): void {
		$key = self::SEEN . hash( 'sha256', (string) $auth->getLastAssertionId() );
		if ( get_transient( $key ) ) {
			throw new Refused( 'assertion replayed' );
		}
		// Check-then-set, not atomic; two simultaneous posts of one assertion still log in the same user. Use add_option if that ever matters.
		set_transient( $key, 1, max( 60, (int) $auth->getLastAssertionNotOnOrAfter() - time() + Config::CLOCK_SKEW ) );
	}

	/**
	 * Finds the user by the stored provider id, then login (the sanitised NameID), then email. Creates one only when allowed.
	 *
	 * @param string                 $name_id NameID.
	 * @param array<string,string[]> $attrs   Attributes.
	 * @throws Refused When nobody may be signed in.
	 */
	private function resolve_user( string $name_id, array $attrs ): \WP_User {
		$first = fn( string $claim ): string => (string) ( $attrs[ $claim ][0] ?? '' );
		$email = strtolower( $first( $this->config->email_attr() ) );
		$oid   = '' === $this->config->id_attr() ? '' : $first( $this->config->id_attr() );
		$login = sanitize_user( $name_id, true );
		if ( '' === $login && '' === $email ) {
			throw new Refused( 'no identity in assertion' );
		}
		$domains = $this->config->allowed_domains();
		if ( $domains && ! in_array( substr( strrchr( '@' . $email, '@' ), 1 ), $domains, true ) ) {
			throw new Refused( 'email domain not allowed' );
		}

		$user = null;
		if ( '' !== $oid ) {
			// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- a rare lookup by the provider's own id, at sign-in only.
			$by_id = get_users(
				array(
					'meta_key'   => self::META_ID, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
					'meta_value' => $oid, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
					'number'     => 2,
				)
			);
			if ( count( $by_id ) > 1 ) {
				throw new Refused( 'provider id matches several users' );
			}
			$user = $by_id[0] ?? null;
		}
		if ( ! $user && '' !== $login ) {
			$user = get_user_by( 'login', $login );
		}
		if ( ! $user && '' !== $email ) {
			$user = get_user_by( 'email', $email );
		}

		if ( ! $user ) {
			return $this->create_user( $login, $email, $first( $this->config->first_name_attr() ), $first( $this->config->last_name_attr() ), $oid, array_map( 'strval', $attrs[ $this->config->group_claim() ] ?? array() ) );
		}
		$stored = (string) get_user_meta( $user->ID, self::META_ID, true );
		if ( '' !== $stored && '' !== $oid && ! hash_equals( $stored, $oid ) ) {
			throw new Refused( 'provider id does not match the account' );
		}
		if ( '' === $stored && '' !== $oid ) {
			update_user_meta( $user->ID, self::META_ID, $oid );
		}
		return $user; // Roles of an existing user are never changed.
	}

	/**
	 * Creates a user, if creation is on.
	 *
	 * @param string   $login  Login.
	 * @param string   $email  Email.
	 * @param string   $first  First name.
	 * @param string   $last   Last name.
	 * @param string   $oid    Provider id.
	 * @param string[] $groups Group ids.
	 * @throws Refused When creation is off or the data is not enough.
	 */
	private function create_user( string $login, string $email, string $first, string $last, string $oid, array $groups ): \WP_User {
		if ( ! $this->config->auto_create() ) {
			throw new Refused( 'unknown user and creation is off' );
		}
		if ( '' === $login || ! is_email( $email ) ) {
			throw new Refused( 'cannot create a user without a login and a valid email' );
		}
		$role = $this->config->default_role();
		foreach ( $this->config->role_map() as $group => $mapped ) {
			if ( in_array( (string) $group, $groups, true ) ) {
				$role = $mapped;
				break;
			}
		}
		$caps = wp_roles()->is_role( $role ) ? get_role( $role )->capabilities : null;
		if ( null === $caps ) {
			throw new Refused( 'the role for a new user does not exist' );
		}
		// Capabilities, not the role's name: a renamed or custom administrator role is still one.
		if ( 'administrator' === $role || array_filter( array_intersect_key( $caps, array_flip( self::ADMIN_CAPS ) ) ) ) {
			throw new Refused( 'refusing to create an administrator from a sign-in' );
		}
		$id = wp_insert_user(
			array(
				'user_login'   => $login,
				'user_email'   => $email,
				'user_pass'    => wp_generate_password( 40 ),
				'first_name'   => $first,
				'last_name'    => $last,
				'display_name' => '' !== trim( "$first $last" ) ? trim( "$first $last" ) : $login,
				'role'         => $role,
			)
		);
		if ( is_wp_error( $id ) ) {
			throw new Refused( 'user creation failed: ' . $id->get_error_code() ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- log only.
		}
		if ( '' !== $oid ) {
			update_user_meta( $id, self::META_ID, $oid );
		}
		return get_user_by( 'id', $id );
	}
}
