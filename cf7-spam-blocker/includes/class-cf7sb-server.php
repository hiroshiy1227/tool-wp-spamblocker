<?php
/**
 * 中央サーバー機能（かんたんセットアップ方式）。
 *
 * 「このサイトを中央サーバーにする」を有効にすると、プラグイン自身が
 * WordPress REST API（/wp-json/cf7sb/v1/list）でブロックリストを配信・受付する。
 * 外部PHPファイルの設置・FTP・キーファイルの同期が一切不要になる。
 *
 * リストは wp_options（cf7sb_server_lists）に保存され、?list= 名ごとに分かれる。
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CF7SB_Server {

	const OPTION_ENABLED = 'cf7sb_server_enabled';
	const OPTION_KEY     = 'cf7sb_server_key';
	const OPTION_LISTS   = 'cf7sb_server_lists';

	public static function init() {
		add_action( 'rest_api_init', array( __CLASS__, 'register_routes' ) );
	}

	public static function is_enabled() {
		return (bool) get_option( self::OPTION_ENABLED, false );
	}

	public static function get_key() {
		return (string) get_option( self::OPTION_KEY, '' );
	}

	/**
	 * このサイトの配信URL（既定リスト）。
	 */
	public static function list_url( $list = 'default' ) {
		return add_query_arg( 'list', rawurlencode( $list ), rest_url( 'cf7sb/v1/list' ) );
	}

	/**
	 * 中央サーバー化する。キーを用意し、このサイト自身の接続設定も自動で整える。
	 * 既に取得済みのリストキャッシュがあれば初期データとして取り込む（移行を簡単に）。
	 */
	public static function enable() {
		update_option( self::OPTION_ENABLED, 1, false );

		$settings = CF7SB_Blocklist::get_settings();

		$key = self::get_key();
		if ( '' === $key ) {
			$key = '' !== $settings['key'] ? $settings['key'] : 'cf7sb-' . bin2hex( random_bytes( 20 ) );
			update_option( self::OPTION_KEY, $key, false );
		}

		$settings['key'] = $key;
		$settings['url'] = self::list_url();
		update_option( CF7SB_Blocklist::OPTION_SETTINGS, $settings, false );

		// 旧方式で取得済みのリストがあれば、サーバー側の初期データとして引き継ぐ
		$lists = get_option( self::OPTION_LISTS, array() );
		if ( empty( $lists['default'] ) ) {
			$cached = get_option( CF7SB_Blocklist::OPTION_LIST, array() );
			if ( ! empty( $cached['domains'] ) || ! empty( $cached['emails'] ) || ! empty( $cached['keywords'] ) || ! empty( $cached['message'] ) ) {
				$lists['default'] = array(
					'domains'  => isset( $cached['domains'] ) ? (array) $cached['domains'] : array(),
					'emails'   => isset( $cached['emails'] ) ? (array) $cached['emails'] : array(),
					'keywords' => isset( $cached['keywords'] ) ? (array) $cached['keywords'] : array(),
					'message'  => isset( $cached['message'] ) ? (string) $cached['message'] : '',
					'updated'  => date( 'c' ),
				);
				update_option( self::OPTION_LISTS, $lists, false );
			}
		}

		CF7SB_Blocklist::refresh();
	}

	public static function disable() {
		delete_option( self::OPTION_ENABLED ); // リストデータとキーは保持（再有効化に備える）
	}

	private static function sanitize_list_name( $name ) {
		$name = is_string( $name ) ? $name : 'default';
		return preg_match( '/^[a-zA-Z0-9_-]{1,50}$/', $name ) ? $name : 'default';
	}

	/**
	 * @return array{domains: array, emails: array, keywords: array, message: string, updated: ?string}
	 */
	public static function get_list( $name ) {
		$lists = get_option( self::OPTION_LISTS, array() );
		$name  = self::sanitize_list_name( $name );
		$list  = isset( $lists[ $name ] ) && is_array( $lists[ $name ] ) ? $lists[ $name ] : array();
		return array(
			'domains'        => isset( $list['domains'] ) ? (array) $list['domains'] : array(),
			'emails'         => isset( $list['emails'] ) ? (array) $list['emails'] : array(),
			'keywords'       => isset( $list['keywords'] ) ? (array) $list['keywords'] : array(),
			'patterns'       => isset( $list['patterns'] ) ? (array) $list['patterns'] : array(),
			'message'        => isset( $list['message'] ) ? (string) $list['message'] : '',
			'block_domains'  => isset( $list['block_domains'] ) ? (bool) $list['block_domains'] : true,
			'block_emails'   => isset( $list['block_emails'] ) ? (bool) $list['block_emails'] : true,
			'block_keywords' => isset( $list['block_keywords'] ) ? (bool) $list['block_keywords'] : true,
			'block_uuid'     => isset( $list['block_uuid'] ) ? (bool) $list['block_uuid'] : true,
			'block_link'     => isset( $list['block_link'] ) ? (bool) $list['block_link'] : false,
			// v2.12.0で相互リンクフィルターから分離。未保存の間は旧設定を引き継ぐ（更新直後の保護切れを防ぐ）
			'block_sales'    => isset( $list['block_sales'] ) ? (bool) $list['block_sales'] : ( isset( $list['block_link'] ) && (bool) $list['block_link'] ),
			// v2.16.0で外注・パートナーフィルターを追加。未保存の間は営業メールフィルターの設定を引き継ぐ
			'block_partner'  => isset( $list['block_partner'] ) ? (bool) $list['block_partner'] : ( isset( $list['block_sales'] ) ? (bool) $list['block_sales'] : ( isset( $list['block_link'] ) && (bool) $list['block_link'] ) ),
			'updated'        => isset( $list['updated'] ) ? $list['updated'] : null,
		);
	}

	/**
	 * リストを保存して、保存後の内容を返す。
	 */
	public static function save_list( $name, $data ) {
		$name  = self::sanitize_list_name( $name );
		$clean = array(
			'domains'        => CF7SB_Blocklist::sanitize_lines( isset( $data['domains'] ) ? $data['domains'] : array() ),
			'emails'         => CF7SB_Blocklist::sanitize_lines( isset( $data['emails'] ) ? $data['emails'] : array() ),
			'keywords'       => CF7SB_Blocklist::sanitize_lines( isset( $data['keywords'] ) ? $data['keywords'] : array() ),
			'patterns'       => CF7SB_Blocklist::sanitize_patterns( isset( $data['patterns'] ) ? $data['patterns'] : array() ),
			'block_domains'  => isset( $data['block_domains'] ) ? (bool) $data['block_domains'] : true,
			'block_emails'   => isset( $data['block_emails'] ) ? (bool) $data['block_emails'] : true,
			'block_keywords' => isset( $data['block_keywords'] ) ? (bool) $data['block_keywords'] : true,
			'block_uuid'     => isset( $data['block_uuid'] ) ? (bool) $data['block_uuid'] : true,
			'block_link'     => isset( $data['block_link'] ) ? (bool) $data['block_link'] : false,
			'block_sales'    => isset( $data['block_sales'] ) ? (bool) $data['block_sales'] : false,
			'block_partner'  => isset( $data['block_partner'] ) ? (bool) $data['block_partner'] : false,
			'message'        => isset( $data['message'] ) && is_string( $data['message'] )
				? mb_substr( trim( wp_strip_all_tags( $data['message'] ) ), 0, 500 )
				: '',
			'updated'        => date( 'c' ),
		);

		$lists          = get_option( self::OPTION_LISTS, array() );
		$lists[ $name ] = $clean;
		update_option( self::OPTION_LISTS, $lists, false );

		return $clean;
	}

	/**
	 * URLがこのサイト自身の配信URLを指しているならリスト名を返す（HTTPを介さない近道用）。
	 *
	 * @return string|null
	 */
	public static function local_list_name( $url ) {
		if ( ! self::is_enabled() || ! $url ) {
			return null;
		}
		$u    = wp_parse_url( $url );
		$site = wp_parse_url( home_url() );
		if ( empty( $u['host'] ) || empty( $site['host'] )
			|| strtolower( $u['host'] ) !== strtolower( $site['host'] ) ) {
			return null;
		}
		$u_port = isset( $u['port'] ) ? (int) $u['port'] : 0;
		$s_port = isset( $site['port'] ) ? (int) $site['port'] : 0;
		if ( $u_port !== $s_port ) {
			return null;
		}

		$args = array();
		if ( ! empty( $u['query'] ) ) {
			parse_str( $u['query'], $args );
		}
		$path_hit  = ! empty( $u['path'] ) && false !== strpos( $u['path'], '/cf7sb/v1/list' );
		$route_hit = ! empty( $args['rest_route'] ) && false !== strpos( (string) $args['rest_route'], '/cf7sb/v1/list' );
		if ( ! $path_hit && ! $route_hit ) {
			return null;
		}

		return self::sanitize_list_name( isset( $args['list'] ) ? $args['list'] : 'default' );
	}

	/** 接続サイト一覧の保存先と保持件数 */
	const OPTION_SITES = 'cf7sb_server_sites';
	const MAX_SITES    = 100;

	/**
	 * リストを取得しにきたサイトを記録する（プラグイン導入サイトの一覧用）。
	 * サイトURLをキーにするため、同じサイトからの再取得では最終確認日時が更新される。
	 */
	public static function record_site( $args ) {
		$url = isset( $args['url'] ) ? esc_url_raw( (string) $args['url'] ) : '';
		if ( '' === $url ) {
			return false;
		}

		$sites = get_option( self::OPTION_SITES, array() );
		$id    = md5( untrailingslashit( strtolower( $url ) ) );

		$sites[ $id ] = array(
			'url'       => $url,
			'name'      => mb_substr( sanitize_text_field( (string) ( isset( $args['name'] ) ? $args['name'] : '' ) ), 0, 100 ),
			'version'   => preg_replace( '/[^0-9.]/', '', (string) ( isset( $args['version'] ) ? $args['version'] : '' ) ),
			'list'      => self::sanitize_list_name( isset( $args['list'] ) ? $args['list'] : 'default' ),
			'role'      => ( isset( $args['role'] ) && 'central' === $args['role'] ) ? 'central' : 'client',
			'last_seen' => time(),
		);

		// 古い記録から溢れさせる（最終確認が新しい順に保持）
		if ( count( $sites ) > self::MAX_SITES ) {
			uasort( $sites, function ( $a, $b ) {
				return $b['last_seen'] <=> $a['last_seen'];
			} );
			$sites = array_slice( $sites, 0, self::MAX_SITES, true );
		}

		update_option( self::OPTION_SITES, $sites, false );
		return true;
	}

	/**
	 * 接続サイト一覧（最終確認が新しい順）。
	 */
	public static function get_sites() {
		$sites = get_option( self::OPTION_SITES, array() );
		if ( ! is_array( $sites ) ) {
			return array();
		}
		uasort( $sites, function ( $a, $b ) {
			// 中央サーバーを先頭に、あとは最終確認が新しい順
			if ( ( 'central' === $a['role'] ) !== ( 'central' === $b['role'] ) ) {
				return ( 'central' === $a['role'] ) ? -1 : 1;
			}
			return $b['last_seen'] <=> $a['last_seen'];
		} );
		foreach ( $sites as $id => $site ) {
			$sites[ $id ]['id'] = $id;
		}
		return array_values( $sites );
	}

	public static function remove_site( $id ) {
		$sites = get_option( self::OPTION_SITES, array() );
		unset( $sites[ (string) $id ] );
		update_option( self::OPTION_SITES, $sites, false );
		return true;
	}

	/** ブロックログの保存先（v2.21.0から専用テーブルで全件保持。OPTION_LOGS は旧方式からの移行用） */
	const OPTION_LOGS     = 'cf7sb_server_logs';
	const OPTION_LOGS_DB  = 'cf7sb_logs_db_version';
	const LOGS_DB_VERSION = '1';
	/** Googleスプレッドシート連携（Apps Script のウェブアプリURL） */
	const OPTION_SHEET = 'cf7sb_server_sheet_url';
	const OPTION_SHEET_LINK = 'cf7sb_server_sheet_link';

	public static function logs_table() {
		global $wpdb;
		return $wpdb->prefix . 'cf7sb_logs';
	}

	/**
	 * ログ専用テーブルを用意し、旧オプション保存のログを移行する。
	 * プラグイン更新では有効化フックが走らないため、ログを扱う直前に毎回確認する
	 * （移行済みならオプション1回の読み取りだけで戻る）。
	 *
	 * @return bool テーブルが使えるか
	 */
	public static function ensure_logs_table() {
		if ( self::LOGS_DB_VERSION === get_option( self::OPTION_LOGS_DB ) ) {
			return true;
		}

		global $wpdb;
		$table   = self::logs_table();
		$charset = $wpdb->get_charset_collate();
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			list_name varchar(50) NOT NULL DEFAULT 'default',
			log_time int(10) unsigned NOT NULL DEFAULT 0,
			site_name varchar(100) NOT NULL DEFAULT '',
			form_name varchar(100) NOT NULL DEFAULT '',
			rule_key varchar(32) NOT NULL DEFAULT '',
			matched_value varchar(200) NOT NULL DEFAULT '',
			field_name varchar(100) NOT NULL DEFAULT '',
			email varchar(200) NOT NULL DEFAULT '',
			excerpt text NOT NULL,
			ip varchar(45) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY list_time (list_name,log_time)
		) {$charset};" );

		if ( $table !== $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) ) {
			return false; // 作成できない環境では旧方式のまま動かし、次回また試す
		}

		// 旧オプション保存のログを移行（古い順に入れて、IDの並び＝時系列にする）
		$old = get_option( self::OPTION_LOGS, array() );
		if ( is_array( $old ) ) {
			foreach ( $old as $old_name => $entries ) {
				if ( ! is_array( $entries ) ) {
					continue;
				}
				foreach ( array_reverse( $entries ) as $entry ) {
					self::insert_log_row( self::sanitize_list_name( $old_name ), self::sanitize_log_entry( (array) $entry ) );
				}
			}
		}
		delete_option( self::OPTION_LOGS );
		update_option( self::OPTION_LOGS_DB, self::LOGS_DB_VERSION, false );
		return true;
	}

	private static function insert_log_row( $name, $entry ) {
		global $wpdb;
		$wpdb->insert(
			self::logs_table(),
			array(
				'list_name'     => $name,
				'log_time'      => $entry['time'],
				'site_name'     => $entry['site'],
				'form_name'     => $entry['form'],
				'rule_key'      => $entry['rule'],
				'matched_value' => $entry['matched'],
				'field_name'    => $entry['field'],
				'email'         => $entry['email'],
				'excerpt'       => $entry['excerpt'],
				'ip'            => $entry['ip'],
			),
			array( '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);
	}

	/**
	 * ログ1件を正規化する（保存する情報を限定し、長さも制限する）。
	 */
	private static function sanitize_log_entry( $entry ) {
		$text = function ( $value, $length ) {
			return mb_substr( trim( wp_strip_all_tags( (string) $value ) ), 0, $length );
		};
		return array(
			'time'    => isset( $entry['time'] ) ? (int) $entry['time'] : time(),
			'site'    => $text( isset( $entry['site'] ) ? $entry['site'] : '', 100 ),
			'form'    => $text( isset( $entry['form'] ) ? $entry['form'] : '', 100 ),
			'rule'    => preg_replace( '/[^a-z_]/', '', (string) ( isset( $entry['rule'] ) ? $entry['rule'] : '' ) ),
			'matched' => $text( isset( $entry['matched'] ) ? $entry['matched'] : '', 200 ),
			'field'   => $text( isset( $entry['field'] ) ? $entry['field'] : '', 100 ),
			'email'   => $text( isset( $entry['email'] ) ? $entry['email'] : '', 200 ),
			'excerpt' => $text( isset( $entry['excerpt'] ) ? $entry['excerpt'] : '', 2000 ),
			'ip'      => $text( isset( $entry['ip'] ) ? $entry['ip'] : '', 45 ),
		);
	}

	/**
	 * ブロックログを1件追加する（件数の上限なし）。
	 * スプレッドシート連携が設定されていれば、あわせて1行送る。
	 */
	public static function add_log( $name, $entry ) {
		$name  = self::sanitize_list_name( $name );
		$clean = self::sanitize_log_entry( $entry );

		if ( self::ensure_logs_table() ) {
			self::insert_log_row( $name, $clean );
		} else {
			// テーブルを作れない環境のみ、従来のオプション保存（500件まで）で動かす
			$logs = get_option( self::OPTION_LOGS, array() );
			$list = ( isset( $logs[ $name ] ) && is_array( $logs[ $name ] ) ) ? $logs[ $name ] : array();
			array_unshift( $list, $clean );
			$logs[ $name ] = array_slice( $list, 0, 500 );
			update_option( self::OPTION_LOGS, $logs, false );
		}

		self::push_to_sheet( $name, $clean );
		return true;
	}

	/**
	 * @return array{logs: array, total: int, counts: array}
	 */
	public static function get_logs( $name, $limit = 100, $offset = 0 ) {
		$name   = self::sanitize_list_name( $name );
		$limit  = max( 1, min( 200, (int) $limit ) );
		$offset = max( 0, (int) $offset );

		if ( ! self::ensure_logs_table() ) {
			// テーブルを作れない環境では旧オプション保存から返す
			$logs = get_option( self::OPTION_LOGS, array() );
			$list = ( isset( $logs[ $name ] ) && is_array( $logs[ $name ] ) ) ? $logs[ $name ] : array();
			$counts = array();
			foreach ( $list as $row ) {
				$rule            = isset( $row['rule'] ) ? $row['rule'] : '';
				$counts[ $rule ] = isset( $counts[ $rule ] ) ? $counts[ $rule ] + 1 : 1;
			}
			arsort( $counts );
			return array(
				'logs'   => array_slice( $list, $offset, $limit ),
				'total'  => count( $list ),
				'counts' => $counts,
			);
		}

		global $wpdb;
		$table = self::logs_table();

		$total  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE list_name = %s", $name ) );
		$counts = array();
		$count_rows = $wpdb->get_results(
			$wpdb->prepare( "SELECT rule_key, COUNT(*) AS cnt FROM {$table} WHERE list_name = %s GROUP BY rule_key ORDER BY cnt DESC", $name ),
			ARRAY_A
		);
		foreach ( (array) $count_rows as $count_row ) {
			$counts[ (string) $count_row['rule_key'] ] = (int) $count_row['cnt'];
		}

		$rows = $wpdb->get_results(
			$wpdb->prepare( "SELECT * FROM {$table} WHERE list_name = %s ORDER BY id DESC LIMIT %d OFFSET %d", $name, $limit, $offset ),
			ARRAY_A
		);
		$logs = array();
		foreach ( (array) $rows as $row ) {
			$logs[] = array(
				'time'    => (int) $row['log_time'],
				'site'    => (string) $row['site_name'],
				'form'    => (string) $row['form_name'],
				'rule'    => (string) $row['rule_key'],
				'matched' => (string) $row['matched_value'],
				'field'   => (string) $row['field_name'],
				'email'   => (string) $row['email'],
				'excerpt' => (string) $row['excerpt'],
				'ip'      => (string) $row['ip'],
			);
		}

		return array(
			'logs'   => $logs,
			'total'  => $total,
			'counts' => $counts,
		);
	}

	public static function clear_logs( $name ) {
		$name = self::sanitize_list_name( $name );

		if ( self::ensure_logs_table() ) {
			global $wpdb;
			$wpdb->delete( self::logs_table(), array( 'list_name' => $name ), array( '%s' ) );
		}

		// 旧方式の残りも消しておく（移行前に消去された場合に備える）
		$logs = get_option( self::OPTION_LOGS, array() );
		if ( is_array( $logs ) && isset( $logs[ $name ] ) ) {
			unset( $logs[ $name ] );
			update_option( self::OPTION_LOGS, $logs, false );
		}
		return true;
	}

	public static function get_sheet_url() {
		return (string) get_option( self::OPTION_SHEET, '' );
	}

	public static function save_sheet_url( $url ) {
		update_option( self::OPTION_SHEET, (string) $url, false );
	}

	/** 連携先スプレッドシートのURL（Apps Script が応答で返したもの。「スプレッドシートを開く」に使う） */
	public static function get_sheet_link() {
		return (string) get_option( self::OPTION_SHEET_LINK, '' );
	}

	public static function save_sheet_link( $link ) {
		update_option( self::OPTION_SHEET_LINK, (string) $link, false );
	}

	/**
	 * Googleスプレッドシート（Apps Script のウェブアプリ）へログを1行送る。
	 * 通常は応答を待たない（フォームの送信を遅らせない）。失敗してもログ本体には影響しない。
	 * $blocking のときは応答の中身まで読む。Apps Script は結果を 302 で別URLへ転送するが、
	 * WordPress は 302 を POST のまま追う（GET に変えるのは 303 だけ）ため、転送先は自分で GET する。
	 *
	 * @return array|WP_Error|null 未設定なら null
	 */
	public static function push_to_sheet( $name, $entry, $blocking = false, $url = null ) {
		$url = ( null === $url ) ? self::get_sheet_url() : (string) $url;
		if ( '' === $url ) {
			return null;
		}

		$response = wp_remote_post( $url, array(
			'timeout'     => $blocking ? 15 : 8,
			'blocking'    => $blocking,
			'redirection' => 0,
			'headers'     => array( 'Content-Type' => 'application/json; charset=utf-8' ),
			'body'        => wp_json_encode( array(
				'time'    => wp_date( 'Y-m-d H:i:s', $entry['time'] ),
				'site'    => $entry['site'],
				'rule'    => CF7SB_Blocklist::rule_label( $entry['rule'] ),
				'matched' => $entry['matched'],
				'email'   => $entry['email'],
				'excerpt' => $entry['excerpt'],
				'field'   => $entry['field'],
				'form'    => $entry['form'],
				'ip'      => $entry['ip'],
				'list'    => $name,
			) ),
		) );
		if ( ! $blocking || is_wp_error( $response ) ) {
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code >= 300 && $code < 400 ) {
			$location = (string) wp_remote_retrieve_header( $response, 'location' );
			if ( false !== strpos( $location, '//accounts.google.com/' ) ) {
				return new WP_Error( 'cf7sb_sheet_login', 'Googleのログイン画面に転送されました。デプロイの「アクセスできるユーザー」を「全員」にしてください。' );
			}
			if ( 0 === strpos( $location, 'https://script.googleusercontent.com/' ) ) {
				$response = wp_remote_get( $location, array( 'timeout' => 15 ) );
			}
		}
		return $response;
	}

	/**
	 * テスト行を1行送り、連携できているかを確かめる。
	 *
	 * @param string|null $url 省略時は保存済みのURL
	 * @return array{ok: bool, link: string, error: string} link は Apps Script が返したシートのURL
	 */
	public static function test_sheet( $url = null ) {
		$response = self::push_to_sheet( 'default', array(
			'time'    => time(),
			'site'    => get_bloginfo( 'name' ),
			'form'    => '（テスト）',
			'rule'    => 'test',
			'matched' => '-',
			'field'   => '-',
			'email'   => 'test@example.com',
			'excerpt' => 'CF7 Spam Blocker からのテスト送信です。この行が追記されていれば連携は正常です。',
			'ip'      => '',
		), true, $url );

		$result = array( 'ok' => false, 'link' => '', 'error' => '' );
		if ( null === $response ) {
			$result['error'] = 'ウェブアプリのURLが未設定です。';
			return $result;
		}
		if ( is_wp_error( $response ) ) {
			$result['error'] = $response->get_error_message();
			return $result;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = trim( (string) wp_remote_retrieve_body( $response ) );
		$data = json_decode( $body, true );
		// 'ok' は以前の貼り付けコード（シートに紐づけた方式）の応答
		if ( 200 === $code && ( 'ok' === $body || ( is_array( $data ) && ! empty( $data['ok'] ) ) ) ) {
			$result['ok'] = true;
			if ( is_array( $data ) && ! empty( $data['sheet'] ) && 0 === strpos( (string) $data['sheet'], 'https://docs.google.com/' ) ) {
				$result['link'] = esc_url_raw( $data['sheet'] );
			}
			return $result;
		}

		if ( 200 !== $code ) {
			$result['error'] = 'HTTP ' . $code . '（URLが「…/exec」で終わっているか、デプロイ済みかを確認してください）';
		} else {
			$text            = trim( preg_replace( '/\s+/u', ' ', wp_strip_all_tags( $body ) ) );
			$result['error'] = 'Apps Script から想定外の応答がありました' . ( '' !== $text ? '：' . mb_substr( $text, 0, 120 ) : '' )
				. '（コードを貼り付けて保存したあとにデプロイしたかを確認してください）';
		}
		return $result;
	}

	public static function register_routes() {
		if ( ! self::is_enabled() ) {
			return;
		}
		register_rest_route(
			'cf7sb/v1',
			'/list',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( __CLASS__, 'handle_get' ),
					'permission_callback' => '__return_true',
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( __CLASS__, 'handle_post' ),
					'permission_callback' => '__return_true',
				),
			)
		);
		// ログは送信内容を含むため、閲覧・記録・消去のすべてに秘密キーを要求する
		register_rest_route(
			'cf7sb/v1',
			'/log',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( __CLASS__, 'handle_log_get' ),
					'permission_callback' => '__return_true',
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( __CLASS__, 'handle_log_post' ),
					'permission_callback' => '__return_true',
				),
				array(
					'methods'             => 'DELETE',
					'callback'            => array( __CLASS__, 'handle_log_delete' ),
					'permission_callback' => '__return_true',
				),
			)
		);
		register_rest_route(
			'cf7sb/v1',
			'/sites',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( __CLASS__, 'handle_sites_get' ),
					'permission_callback' => '__return_true',
				),
				array(
					'methods'             => 'DELETE',
					'callback'            => array( __CLASS__, 'handle_sites_delete' ),
					'permission_callback' => '__return_true',
				),
			)
		);
	}

	public static function handle_sites_get( $request ) {
		$allowed = self::check_key( $request );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		$response = rest_ensure_response( array( 'sites' => self::get_sites() ) );
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	public static function handle_sites_delete( $request ) {
		$allowed = self::check_key( $request );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		self::remove_site( $request->get_param( 'id' ) );
		return rest_ensure_response( array( 'removed' => true ) );
	}

	/**
	 * 秘密キーを照合する。一致しなければ WP_Error を返す。
	 *
	 * @return true|WP_Error
	 */
	private static function check_key( $request ) {
		$sent_key = (string) $request->get_header( 'X-CF7SB-Key' );
		$key      = self::get_key();
		if ( '' === $key || ! hash_equals( $key, $sent_key ) ) {
			return new WP_Error( 'cf7sb_forbidden', '秘密キーが一致しません。', array( 'status' => 403 ) );
		}
		return true;
	}

	public static function handle_log_get( $request ) {
		$allowed = self::check_key( $request );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		$limit    = (int) $request->get_param( 'limit' );
		$offset   = (int) $request->get_param( 'offset' );
		$response = rest_ensure_response( self::get_logs( $request->get_param( 'list' ), $limit ? $limit : 100, $offset ) );
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	public static function handle_log_post( $request ) {
		$allowed = self::check_key( $request );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		$data = $request->get_json_params();
		if ( ! is_array( $data ) ) {
			return new WP_Error( 'cf7sb_bad_request', 'JSONの解析に失敗しました。', array( 'status' => 400 ) );
		}
		self::add_log( $request->get_param( 'list' ), $data );
		return rest_ensure_response( array( 'logged' => true ) );
	}

	public static function handle_log_delete( $request ) {
		$allowed = self::check_key( $request );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		self::clear_logs( $request->get_param( 'list' ) );
		return rest_ensure_response( array( 'cleared' => true ) );
	}

	public static function handle_get( $request ) {
		// 秘密キーが一致する取得元は、接続サイトとして記録する（追加のリクエストは不要）
		$key      = self::get_key();
		$sent_key = (string) $request->get_header( 'X-CF7SB-Key' );
		if ( '' !== $key && hash_equals( $key, $sent_key ) && $request->get_param( 'site_url' ) ) {
			self::record_site( array(
				'url'     => $request->get_param( 'site_url' ),
				'name'    => $request->get_param( 'site_name' ),
				'version' => $request->get_param( 'ver' ),
				'list'    => $request->get_param( 'list' ),
				'role'    => 'client',
			) );
		}

		$response = rest_ensure_response( self::get_list( $request->get_param( 'list' ) ) );
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	public static function handle_post( $request ) {
		$sent_key = (string) $request->get_header( 'X-CF7SB-Key' );
		$key      = self::get_key();
		if ( '' === $key || ! hash_equals( $key, $sent_key ) ) {
			return new WP_Error( 'cf7sb_forbidden', '秘密キーが一致しません。', array( 'status' => 403 ) );
		}

		$data = $request->get_json_params();
		if ( ! is_array( $data ) ) {
			return new WP_Error( 'cf7sb_bad_request', 'JSONの解析に失敗しました。', array( 'status' => 400 ) );
		}

		return rest_ensure_response( self::save_list( $request->get_param( 'list' ), $data ) );
	}
}
