<?php
/**
 * The plugin inside WordPress: switched off by default, the sign-in flow, break-glass, metadata, logging.
 *
 * @package Shakewell\SamlSso
 */

namespace Shakewell\SamlSso\Tests;

use Shakewell\SamlSso\Acs;
use Shakewell\SamlSso\Config;
use Shakewell\SamlSso\Plugin;
use WP_UnitTestCase;

/**
 * Settings come from the environment here, as on a server.
 */
final class PluginTest extends WP_UnitTestCase {

	private const KEYS = array( 'ENABLED', 'IDP_ENTITY_ID', 'IDP_SSO_URL', 'IDP_CERTS', 'SP_BASE_URL', 'SP_ENTITY_ID', 'AUTO_CREATE', 'ALLOWED_DOMAINS', 'AUTO_REDIRECT', 'IDP_SLO_URL' );

	/** @var array{priv: string, cert: string} */
	private array $idp;

	private string $log = '';

	public function set_up(): void {
		parent::set_up();
		$this->idp = Fixture::make_idp();
		$this->log = tempnam( sys_get_temp_dir(), 'sso' );
		ini_set( 'error_log', $this->log ); // phpcs:ignore WordPress.PHP.IniSet.Risky
		add_filter( 'send_auth_cookies', '__return_false' );
	}

	public function tear_down(): void {
		foreach ( self::KEYS as $key ) {
			putenv( Config::PREFIX . $key );
		}
		putenv( 'SAML_AUTO_CREATE' );
		unset( $_POST['SAMLResponse'], $_POST['RelayState'], $_SERVER['REQUEST_METHOD'], $_SERVER['QUERY_STRING']);
		$_COOKIE = array();
		$_GET                   = array();
		$_REQUEST               = array();
		$_SERVER['REQUEST_URI'] = '/';
		wp_set_current_user( 0 );
		unlink( $this->log );
		parent::tear_down();
	}

	private function enable( array $extra = array() ): void {
		$env = $extra + array(
			'ENABLED'       => 'true',
			'IDP_ENTITY_ID' => Fixture::IDP,
			'IDP_SSO_URL'   => Fixture::SSO,
			'IDP_CERTS'     => Fixture::pem_body( $this->idp['cert'] ),
			'SP_BASE_URL'   => Fixture::BASE,
			'SP_ENTITY_ID'  => Fixture::SP,
		);
		foreach ( $env as $k => $v ) {
			putenv( Config::PREFIX . $k . '=' . $v );
		}
		Plugin::boot();
	}

	/** Posts a response to the ACS and returns the redirect target, or throws what wp_die throws. */
	private function post( string $response, string $relay = '' ): string {
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_SERVER['REQUEST_URI']    = '/';
		$_POST['SAMLResponse']     = $response;
		$_POST['RelayState']       = $relay;
		add_filter(
			'wp_redirect',
			function ( $location ) {
				throw new \RuntimeException( 'redirect:' . $location );
			}
		);
		try {
			Plugin::acs();
		} catch ( \RuntimeException $e ) {
			return $e->getMessage();
		}
		return 'no redirect';
	}

	private function logged(): string {
		return (string) file_get_contents( $this->log );
	}

	public function test_plugin_boots_on_plugins_loaded(): void {
		$this->assertNotFalse( has_action( 'plugins_loaded', array( Plugin::class, 'boot' ) ) );
	}

	public function test_off_by_default_registers_nothing(): void {
		Plugin::boot();
		$this->assertFalse( has_action( 'init', array( Plugin::class, 'acs' ) ) );
		$this->assertFalse( has_action( 'login_form', array( Plugin::class, 'link' ) ) );
		$this->assertFalse( has_action( 'login_form_' . Plugin::ACTION_METADATA, array( Plugin::class, 'metadata' ) ) );
	}

	public function test_enabled_but_incomplete_stays_inert_and_says_what_is_missing(): void {
		putenv( Config::PREFIX . 'ENABLED=true' );
		Plugin::boot();
		$this->assertFalse( has_action( 'init', array( Plugin::class, 'acs' ) ) );
		$this->assertStringContainsString( 'SHAKEWELL_SAML_SSO_IDP_ENTITY_ID', $this->logged() );
	}

	public function test_enabled_registers_the_endpoints(): void {
		$this->enable();
		$this->assertSame( 1, has_action( 'init', array( Plugin::class, 'acs' ) ) );
		$this->assertNotFalse( has_action( 'login_form_' . Plugin::ACTION_LOGIN, array( Plugin::class, 'login' ) ) );
		$this->assertNotFalse( has_action( 'login_form_' . Plugin::ACTION_METADATA, array( Plugin::class, 'metadata' ) ) );
		$this->assertNotFalse( has_action( 'login_form_' . Plugin::ACTION_SLS, array( Plugin::class, 'sls' ) ) );
		ob_start();
		Plugin::link();
		$this->assertStringContainsString( 'action=' . Plugin::ACTION_LOGIN, ob_get_clean() );
	}

	public function test_valid_signed_response_logs_the_matching_user_in(): void {
		$this->enable();
		$id = self::factory()->user->create(
			array(
				'user_login' => 'jane@example.test',
				'user_email' => 'jane@example.test',
				'role'       => 'editor',
			)
		);
		$to = $this->post( Fixture::response( $this->idp, Fixture::request_id() ), '/wp/wp-admin/edit.php' );
		$this->assertSame( 'redirect:https://sso.example.test/wp/wp-admin/edit.php', $to );
		$this->assertSame( $id, get_current_user_id() );
	}

	public function test_a_refused_response_logs_nobody_in_and_shows_a_plain_page(): void {
		$this->enable();
		self::factory()->user->create(
			array(
				'user_login' => 'jane@example.test',
				'user_email' => 'jane@example.test',
			)
		);
		$other = Fixture::make_idp();
		$this->expectException( \WPDieException::class );
		try {
			$this->post( Fixture::response( $other, Fixture::request_id() ) );
		} finally {
			$this->assertSame( 0, get_current_user_id() );
		}
	}

	public function test_a_post_to_another_path_is_ignored(): void {
		$this->enable();
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_SERVER['REQUEST_URI']    = '/somewhere-else/';
		$_POST['SAMLResponse']     = 'x';
		Plugin::acs();
		$this->assertSame( '', $this->logged() );
	}

	public function test_break_glass_local_login_still_works_with_sso_on(): void {
		$this->enable();
		self::factory()->user->create(
			array(
				'user_login' => 'localadmin',
				'user_pass'  => 'a-long-local-pass-1',
				'role'       => 'administrator',
			)
		);
		$user = wp_authenticate( 'localadmin', 'a-long-local-pass-1' );
		$this->assertInstanceOf( \WP_User::class, $user );
		$this->assertFalse( has_filter( 'authenticate', array( Plugin::class, 'acs' ) ) );
		$this->assertInstanceOf( \WP_Error::class, wp_authenticate( 'localadmin', 'wrong' ) );
	}

	public function test_metadata_names_the_entity_and_the_acs_and_needs_no_certificate(): void {
		$xml = Plugin::metadata_xml( Fixture::config( array( 'AAAA' ) ) );
		$this->assertStringContainsString( 'entityID="' . Fixture::SP . '"', $xml );
		$this->assertStringContainsString( 'Location="' . Fixture::ACS . '"', $xml );
		$this->assertStringNotContainsString( 'X509Certificate', $xml );
		$this->assertStringContainsString( 'action=' . Plugin::ACTION_SLS, $xml );
	}

	public function test_nothing_personal_reaches_the_log(): void {
		$this->enable( array( 'ALLOWED_DOMAINS' => 'allowed.test' ) );
		self::factory()->user->create(
			array(
				'user_login' => 'jane@example.test',
				'user_email' => 'jane@example.test',
			)
		);
		$attrs = array(
			Config::CLAIM_EMAIL => array( 'jane@example.test' ),
			Config::CLAIM_FIRST => array( 'Jane' ),
			Config::CLAIM_LAST  => array( 'Citizen' ),
			Fixture::OID        => array( 'oid-secret-123' ),
		);
		$other = Fixture::make_idp();
		$cases = array(
			array( $this->idp, array( 'attrs' => $attrs ) ), // Domain not allowed.
			array( $other, array( 'attrs' => $attrs ) ), // Wrong key.
			array( $this->idp, array( 'attrs' => $attrs, 'aud' => 'https://evil.example/' ) ), // phpcs:ignore -- Wrong audience.
			array( $this->idp, array( 'attrs' => $attrs, 'sign' => 'none' ) ), // phpcs:ignore -- Unsigned.
		);
		foreach ( $cases as $case ) {
			try {
				$this->post( Fixture::response( $case[0], Fixture::request_id(), $case[1] + array( 'name' => 'jane@example.test' ) ) );
			} catch ( \WPDieException $e ) {
				$this->addToAssertionCount( 1 );
			}
		}
		$log = $this->logged();
		$this->assertNotSame( '', $log, 'refusals are logged' );
		foreach ( array( 'jane', 'Jane', 'Citizen', 'oid-secret-123' ) as $secret ) {
			$this->assertStringNotContainsString( $secret, $log );
		}
	}

	/** Runs a call that redirects and returns where to, or what it did instead. */
	private function redirect_of( callable $f ): string {
		add_filter(
			'wp_redirect',
			function ( $location ) {
				throw new \RuntimeException( 'redirect:' . $location );
			}
		);
		try {
			$f();
		} catch ( \RuntimeException $e ) {
			return $e->getMessage();
		}
		return 'no redirect';
	}

	private function visit_login( array $query = array(), string $method = 'GET' ): string {
		$_SERVER['REQUEST_METHOD'] = $method;
		$_GET                      = $query;
		$_REQUEST                  = $query;
		return $this->redirect_of( fn() => Plugin::auto_login() );
	}

	public function test_auto_redirect_is_not_hooked_unless_asked_for(): void {
		$this->enable();
		$this->assertFalse( has_action( 'login_init', array( Plugin::class, 'auto_login' ) ) );
		$this->enable( array( 'AUTO_REDIRECT' => 'true' ) );
		$this->assertNotFalse( has_action( 'login_init', array( Plugin::class, 'auto_login' ) ) );
	}

	public function test_the_login_page_goes_straight_to_the_identity_provider_and_binds_the_browser(): void {
		$this->enable( array( 'AUTO_REDIRECT' => 'true' ) );
		$to = $this->visit_login( array( 'redirect_to' => 'https://sso.example.test/wp/wp-admin/edit.php' ) );
		$this->assertStringStartsWith( 'redirect:' . Fixture::SSO . '?SAMLRequest=', $to );
		$this->assertStringNotContainsString( 'wp-login.php', explode( '?', $to )[0] );
		$this->assertNotEmpty( array_filter( array_keys( $_COOKIE ), fn( $k ) => str_contains( $k, Acs::BIND_COOKIE ) ), 'the sign-in is tied to this browser' );
	}

	public function test_a_signed_out_visit_to_wp_admin_goes_to_the_identity_provider(): void {
		$this->enable( array( 'AUTO_REDIRECT' => 'true' ) );
		// What core sends someone to when they open wp-admin signed out: wp_login_url( $redirect, true ).
		$to = $this->visit_login(
			array(
				'redirect_to' => 'https://sso.example.test/wp/wp-admin/',
				'reauth'      => '1',
			)
		);
		$this->assertStringStartsWith( 'redirect:' . Fixture::SSO . '?SAMLRequest=', $to );
	}

	public function test_abandoned_sign_ins_cannot_pile_up_cookies(): void {
		$this->enable( array( 'AUTO_REDIRECT' => 'true' ) );
		for ( $i = 0; $i < 5; $i++ ) {
			$_COOKIE[ Acs::BIND_COOKIE . 'old' . $i ] = 'x';
		}
		$this->visit_login();
		$left = array_filter( array_keys( $_COOKIE ), fn( $k ) => str_contains( $k, Acs::BIND_COOKIE ) );
		$this->assertCount( 1, $left, 'the old ones are cleared and the new one is set' );
		$this->assertStringNotContainsString( 'old', (string) reset( $left ) );
	}

	public function test_the_login_page_is_left_alone_for_the_bypass_and_other_visits(): void {
		$this->enable( array( 'AUTO_REDIRECT' => 'true' ) );
		$this->assertSame( 'no redirect', $this->visit_login( array( 'sso' => '0' ) ), 'break-glass' );
		$this->assertStringStartsWith( 'redirect:' . Fixture::SSO, $this->visit_login( array( 'sso' => '1' ) ), 'only sso=0 is the bypass' );
		$this->assertSame( 'no redirect', $this->visit_login( array( 'loggedout' => 'true' ) ) );
		$this->assertSame( 'no redirect', $this->visit_login( array( 'action' => 'lostpassword' ) ) );
		$this->assertSame( 'no redirect', $this->visit_login( array( 'action' => 'logout' ) ) );
		$this->assertSame( 'no redirect', $this->visit_login( array(), 'POST' ), 'a password post' );
		wp_set_current_user( self::factory()->user->create() );
		$this->assertSame( 'no redirect', $this->visit_login() );
	}

	public function test_the_error_page_does_not_lead_back_into_a_redirect(): void {
		$this->enable( array( 'AUTO_REDIRECT' => 'true' ) );
		add_filter(
			'wp_die_handler',
			fn() => function ( $message, $title, $args ) {
				throw new \RuntimeException( 'link:' . $args['link_url'] );
			},
			99
		);
		$this->assertStringContainsString( 'link:', $page = $this->post( Fixture::response( Fixture::make_idp(), Fixture::request_id() ) ) );
		$this->assertStringContainsString( 'sso=0', $page );
	}

	public function test_old_setting_names_are_reported_in_the_log_without_values(): void {
		putenv( 'SAML_AUTO_CREATE=secret-value' );
		Plugin::boot();
		$this->assertStringContainsString( 'SAML_AUTO_CREATE', $this->logged() );
		$this->assertStringNotContainsString( 'secret-value', $this->logged() );
	}

	public function test_logged_reasons_have_no_control_characters_and_a_length_cap(): void {
		( new \ReflectionMethod( Plugin::class, 'log' ) )->invoke( null, "x\n[shakewell-saml-sso] forged line\r\x1b[2J" . str_repeat( 'A', 1000 ) );
		$log = $this->logged();
		$this->assertCount( 1, array_filter( explode( "\n", $log ) ), 'one line, nothing forged' );
		$this->assertStringNotContainsString( "\x1b", $log );
		$this->assertLessThan( 400, strlen( $log ) );
	}

	private function sign_out_with( string $query, ?string $cookie ): string {
		$_SERVER['REQUEST_METHOD'] = 'GET';
		$_SERVER['REQUEST_URI']    = '/wp/wp-login.php?action=' . Plugin::ACTION_SLS . '&' . $query;
		$_SERVER['QUERY_STRING']   = 'action=' . Plugin::ACTION_SLS . '&' . $query;
		parse_str( $_SERVER['QUERY_STRING'], $_GET );
		unset( $_COOKIE[ Plugin::SLO_COOKIE ] );
		if ( null !== $cookie ) {
			$_COOKIE[ Plugin::SLO_COOKIE ] = $cookie;
		}
		return $this->redirect_of( fn() => Plugin::sls() );
	}

	public function test_sign_out_answer_signed_and_matching_our_request_ends_the_session(): void {
		$this->enable( array( 'IDP_SLO_URL' => 'https://login.example.test/tenant-id/logout' ) );
		$before = did_action( 'clear_auth_cookie' );
		$to     = $this->sign_out_with( Fixture::logout_query( $this->idp, '_logout1' ), '_logout1' );
		$this->assertSame( 'redirect:' . home_url( '/' ), $to );
		$this->assertSame( $before + 1, did_action( 'clear_auth_cookie' ) );
		$this->assertArrayNotHasKey( Plugin::SLO_COOKIE, $_COOKIE );
	}

	public function test_sign_out_request_from_the_provider_is_answered_at_the_providers_own_address(): void {
		$this->enable( array( 'IDP_SLO_URL' => 'https://login.example.test/tenant-id/logout' ) );
		$to = $this->sign_out_with( Fixture::logout_query( $this->idp, '_idp_request1', true, true ), null );
		$this->assertStringStartsWith( 'redirect:https://login.example.test/tenant-id/logout?SAMLResponse=', $to, 'a different host: wp_safe_redirect would have refused it' );
	}

	public function test_sign_out_answers_that_are_unsigned_unsolicited_mismatched_or_forged_are_refused(): void {
		$this->enable( array( 'IDP_SLO_URL' => 'https://login.example.test/tenant-id/logout' ) );
		$cases = array(
			'unsigned'                          => array( Fixture::logout_query( $this->idp, '_logout1', false ), '_logout1' ),
			'not a request this browser sent'   => array( Fixture::logout_query( $this->idp, '_logout1' ), null ),
			'answer to a different request'     => array( Fixture::logout_query( $this->idp, '_logout2' ), '_logout1' ),
			'signed by another key'             => array( Fixture::logout_query( Fixture::make_idp(), '_logout1' ), '_logout1' ),
			'unsigned sign-out request from IdP' => array( 'SAMLRequest=' . rawurlencode( base64_encode( gzdeflate( '<x/>' ) ) ), null ), // phpcs:ignore
		);
		foreach ( $cases as $why => $case ) {
			$before = did_action( 'clear_auth_cookie' );
			try {
				$this->sign_out_with( $case[0], $case[1] );
				$this->fail( 'accepted: ' . $why );
			} catch ( \WPDieException $e ) {
				$this->assertSame( $before, did_action( 'clear_auth_cookie' ), $why );
			}
		}
	}

	public function test_logout_at_the_identity_provider_sends_a_request_and_remembers_its_id(): void {
		$this->enable( array( 'IDP_SLO_URL' => 'https://login.example.test/tenant-id/logout' ) );
		$id = self::factory()->user->create();
		update_user_meta( $id, Acs::META_NAME, 'jane@example.test' );
		update_user_meta( $id, Acs::META_INDEX, '_sess1' );
		$to = $this->redirect_of( fn() => Plugin::logout( $id ) );
		$this->assertStringStartsWith( 'redirect:https://login.example.test/tenant-id/logout?SAMLRequest=', $to );
		$this->assertMatchesRegularExpression( '/^[\w.-]+$/', $_COOKIE[ Plugin::SLO_COOKIE ] );
		$this->assertSame( '', get_user_meta( $id, Acs::META_NAME, true ) );
	}

	public function test_logout_does_nothing_for_a_local_login_or_without_a_sign_out_url(): void {
		$this->enable( array( 'IDP_SLO_URL' => 'https://login.example.test/tenant-id/logout' ) );
		$local = self::factory()->user->create();
		$this->assertSame( 'no redirect', $this->redirect_of( fn() => Plugin::logout( $local ) ) );
		putenv( Config::PREFIX . 'IDP_SLO_URL' );
		$this->enable();
		$sso = self::factory()->user->create();
		update_user_meta( $sso, Acs::META_NAME, 'jane@example.test' );
		$this->assertSame( 'no redirect', $this->redirect_of( fn() => Plugin::logout( $sso ) ) );
	}
}
