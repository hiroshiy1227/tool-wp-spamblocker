<?php
/**
 * 設定画面（設定 → CF7 Spam Blocker）。
 * ・接続設定（このサイトにのみ保存）
 * ・ブロックリスト編集（中央サーバーに保存 → 同じリストを参照する全サイトに反映）
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CF7SB_Admin {

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'add_menu' ) );
		add_action( 'admin_post_cf7sb_save_settings', array( __CLASS__, 'handle_save_settings' ) );
		add_action( 'admin_post_cf7sb_save_blocklist', array( __CLASS__, 'handle_save_blocklist' ) );
		add_action( 'admin_post_cf7sb_refresh', array( __CLASS__, 'handle_refresh' ) );
		add_action( 'admin_post_cf7sb_enable_server', array( __CLASS__, 'handle_enable_server' ) );
		add_action( 'admin_post_cf7sb_disable_server', array( __CLASS__, 'handle_disable_server' ) );
		add_action( 'admin_post_cf7sb_clear_logs', array( __CLASS__, 'handle_clear_logs' ) );
		add_action( 'admin_post_cf7sb_save_sheet', array( __CLASS__, 'handle_save_sheet' ) );
		add_action( 'admin_post_cf7sb_sheet_test', array( __CLASS__, 'handle_sheet_test' ) );
		add_action( 'admin_post_cf7sb_remove_site', array( __CLASS__, 'handle_remove_site' ) );
		add_action( 'admin_notices', array( __CLASS__, 'notices' ) );
	}

	public static function add_menu() {
		add_menu_page(
			'CF7 Spam Blocker',
			'Spam Blocker',
			'manage_options',
			'cf7sb',
			array( __CLASS__, 'render_page' ),
			'dashicons-shield',
			58.7
		);
	}

	private static function redirect_back( $notice, $tab = '' ) {
		$url = admin_url( 'admin.php?page=cf7sb' );
		if ( $tab ) {
			$url = add_query_arg( 'tab', $tab, $url );
		}
		wp_safe_redirect( add_query_arg( 'cf7sb_notice', $notice, $url ) );
		exit;
	}

	public static function handle_save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_save_settings' );

		$settings = CF7SB_Blocklist::get_settings();

		// 誤設定防止: 中央サーバー以外のサイトでは、接続済みならURL・キーの直接編集を受け付けない
		// （変更はセットアップコードの貼り付けでのみ可能。中央サーバー自身と、未接続サイトの初回入力は許可）
		$locked = ! CF7SB_Server::is_enabled() && '' !== $settings['url'];
		if ( ! $locked ) {
			$settings['url'] = esc_url_raw( isset( $_POST['cf7sb_url'] ) ? trim( wp_unslash( $_POST['cf7sb_url'] ) ) : '' );
			$settings['key'] = sanitize_text_field( isset( $_POST['cf7sb_key'] ) ? wp_unslash( $_POST['cf7sb_key'] ) : '' );
		}
		// メッセージは v1.8.0 から中央リスト側の共通設定になったため、ここでは扱わない
		// （settings['message'] は中央未設定時のフォールバックとして保持）

		// セットアップコードが貼り付けられていれば、URL・キーをコードから一括設定
		$code = sanitize_text_field( isset( $_POST['cf7sb_setup_code'] ) ? wp_unslash( $_POST['cf7sb_setup_code'] ) : '' );
		if ( '' !== $code ) {
			$decoded = self::decode_setup_code( $code );
			if ( null === $decoded ) {
				set_transient( 'cf7sb_last_error_' . get_current_user_id(), 'セットアップコードの形式が正しくありません。', MINUTE_IN_SECONDS );
				self::redirect_back( 'code_invalid', 'connection' );
			}
			$settings['url'] = $decoded['url'];
			$settings['key'] = $decoded['key'];
		}

		update_option( CF7SB_Blocklist::OPTION_SETTINGS, $settings, false );

		// URL変更直後に取得を試す
		if ( $settings['url'] ) {
			CF7SB_Blocklist::refresh();
		}

		self::redirect_back( 'settings_saved', 'connection' );
	}

	public static function handle_save_blocklist() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_save_blocklist' );

		// 中央サーバーのみ設定可能。接続サイトからの変更は防止する
		$settings  = CF7SB_Blocklist::get_settings();
		$is_client = ( ! CF7SB_Server::is_enabled() && '' !== $settings['url'] );
		if ( $is_client ) {
			wp_die( 'ブロック設定は中央サーバーからのみ変更できます。接続サイトでは自動的に最新の設定が同期されます。' );
		}

		$domains_text   = isset( $_POST['cf7sb_domains'] ) ? (string) wp_unslash( $_POST['cf7sb_domains'] ) : '';
		$emails_text    = isset( $_POST['cf7sb_emails'] ) ? (string) wp_unslash( $_POST['cf7sb_emails'] ) : '';
		$keywords_text  = isset( $_POST['cf7sb_keywords'] ) ? (string) wp_unslash( $_POST['cf7sb_keywords'] ) : '';
		$patterns_text  = isset( $_POST['cf7sb_patterns'] ) ? (string) wp_unslash( $_POST['cf7sb_patterns'] ) : '';
		$message_text   = isset( $_POST['cf7sb_block_message'] ) ? sanitize_text_field( wp_unslash( $_POST['cf7sb_block_message'] ) ) : '';
		if ( '' === $message_text ) {
			$message_text = '迷惑行為と判定されたため送信を拒否しました。';
		}
		$block_domains  = ! empty( $_POST['cf7sb_block_domains'] );
		$block_emails   = ! empty( $_POST['cf7sb_block_emails'] );
		$block_keywords = ! empty( $_POST['cf7sb_block_keywords'] );
		$block_uuid     = ! empty( $_POST['cf7sb_block_uuid'] );
		$block_link     = ! empty( $_POST['cf7sb_block_link'] );
		$block_sales    = ! empty( $_POST['cf7sb_block_sales'] );
		$block_partner  = ! empty( $_POST['cf7sb_block_partner'] );

		$pending = array(
			'domains'        => $domains_text,
			'emails'         => $emails_text,
			'keywords'       => $keywords_text,
			'patterns'       => $patterns_text,
			'message'        => $message_text,
			'block_domains'  => $block_domains,
			'block_emails'   => $block_emails,
			'block_keywords' => $block_keywords,
			'block_uuid'     => $block_uuid,
			'block_link'     => $block_link,
			'block_sales'    => $block_sales,
			'block_partner'  => $block_partner,
		);

		// 正規表現として不正なパターンは保存前に弾いて知らせる（黙って消さない）
		$invalid_patterns = array();
		foreach ( preg_split( '/\r\n|\r|\n/', $patterns_text ) as $line ) {
			$line = trim( $line );
			if ( '' !== $line && false === @preg_match( CF7SB_Blocklist::wrap_pattern( $line ), '' ) ) {
				$invalid_patterns[] = $line;
			}
		}
		if ( $invalid_patterns ) {
			set_transient( 'cf7sb_last_error_' . get_current_user_id(), '正規表現として解釈できない拒否パターンがあります: ' . implode( ' ／ ', $invalid_patterns ), MINUTE_IN_SECONDS );
			set_transient( 'cf7sb_pending_input_' . get_current_user_id(), $pending, 10 * MINUTE_IN_SECONDS );
			self::redirect_back( 'push_failed', 'blocklist' );
		}

		$pushed = CF7SB_Blocklist::push(
			self::textarea_to_array( $domains_text ),
			self::textarea_to_array( $keywords_text ),
			self::textarea_to_array( $emails_text ),
			$message_text,
			preg_split( '/\r\n|\r|\n/', $patterns_text ),
			$block_uuid,
			$block_link,
			$block_sales,
			$block_partner,
			$block_domains,
			$block_emails,
			$block_keywords
		);
		if ( is_wp_error( $pushed ) ) {
			set_transient( 'cf7sb_last_error_' . get_current_user_id(), $pushed->get_error_message(), MINUTE_IN_SECONDS );
			// 入力内容を消さないよう保持して、再表示時にフォームへ戻す
			set_transient( 'cf7sb_pending_input_' . get_current_user_id(), $pending, 10 * MINUTE_IN_SECONDS );
			self::redirect_back( 'push_failed', 'blocklist' );
		}

		delete_transient( 'cf7sb_pending_input_' . get_current_user_id() );
		self::redirect_back( 'blocklist_saved', 'blocklist' );
	}

	public static function handle_clear_logs() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_clear_logs' );

		$cleared = CF7SB_Blocklist::clear_logs();
		if ( is_wp_error( $cleared ) ) {
			set_transient( 'cf7sb_last_error_' . get_current_user_id(), $cleared->get_error_message(), MINUTE_IN_SECONDS );
			self::redirect_back( 'logs_clear_failed', 'log' );
		}

		self::redirect_back( 'logs_cleared', 'log' );
	}

	/**
	 * Googleスプレッドシート連携（Apps Script のウェブアプリURL）を保存する。中央サーバーのみ。
	 * 保存の前にテスト行を1行送り、つながらないURLは保存しない。
	 */
	public static function handle_save_sheet() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_save_sheet' );

		if ( ! CF7SB_Server::is_enabled() ) {
			wp_die( 'スプレッドシート連携は中央サーバーでのみ設定できます。' );
		}

		$url = esc_url_raw( trim( (string) wp_unslash( isset( $_POST['cf7sb_sheet_url'] ) ? $_POST['cf7sb_sheet_url'] : '' ) ) );
		if ( '' === $url ) {
			CF7SB_Server::save_sheet_url( '' );
			CF7SB_Server::save_sheet_link( '' );
			self::redirect_back( 'sheet_removed', 'log' );
		}
		if ( 0 !== strpos( $url, 'https://script.google.com/' ) ) {
			self::sheet_failed( $url, 'Apps Script のウェブアプリURL（https://script.google.com/macros/s/…/exec）を貼り付けてください。' );
		}

		$result = CF7SB_Server::test_sheet( $url );
		if ( ! $result['ok'] ) {
			self::sheet_failed( $url, $result['error'] );
		}

		CF7SB_Server::save_sheet_url( $url );
		CF7SB_Server::save_sheet_link( $result['link'] );
		self::redirect_back( 'sheet_saved', 'log' );
	}

	/** 連携できなかったURLは保存せず、入力欄に戻して原因を表示する。 */
	private static function sheet_failed( $url, $error ) {
		set_transient( 'cf7sb_last_error_' . get_current_user_id(), $error, MINUTE_IN_SECONDS );
		set_transient( 'cf7sb_sheet_pending_' . get_current_user_id(), $url, 10 * MINUTE_IN_SECONDS );
		self::redirect_back( 'sheet_invalid', 'log' );
	}

	/**
	 * スプレッドシート連携のテスト送信（1行追記して応答を確かめる）。中央サーバーのみ。
	 */
	public static function handle_sheet_test() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_sheet_test' );

		if ( ! CF7SB_Server::is_enabled() ) {
			wp_die( 'スプレッドシート連携は中央サーバーでのみ設定できます。' );
		}

		$result = CF7SB_Server::test_sheet();
		if ( ! $result['ok'] ) {
			set_transient( 'cf7sb_last_error_' . get_current_user_id(), $result['error'], MINUTE_IN_SECONDS );
			self::redirect_back( 'sheet_test_failed', 'log' );
		}
		if ( '' !== $result['link'] ) {
			CF7SB_Server::save_sheet_link( $result['link'] );
		}
		self::redirect_back( 'sheet_test_ok', 'log' );
	}

	/**
	 * スプレッドシート連携用の Apps Script。新しいプロジェクトに貼り付けるだけで動き、
	 * 記録先のスプレッドシートは最初の送信で自動作成する（シートに紐づけたプロジェクトなら、そのシートに書く）。
	 */
	private static function gas_code() {
		return <<<'GAS'
// CF7 Spam Blocker → Googleスプレッドシート連携（このまま貼り付けて保存）
function doPost(e) {
  var lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    var book = getBook_();
    var sheet = book.getSheets()[0];
    if (sheet.getLastRow() === 0) {
      sheet.appendRow(['日時', 'サイト名', 'ブロック理由', '該当値', 'メールアドレス', '内容', '項目', 'フォーム', 'IP', 'リスト']);
      sheet.setFrozenRows(1);
    }
    var d = JSON.parse(e.postData.contents);
    var s = function (v) { v = String(v == null ? '' : v); return /^[=+@]/.test(v) ? "'" + v : v; };
    sheet.appendRow([s(d.time), s(d.site), s(d.rule), s(d.matched), s(d.email), s(d.excerpt), s(d.field), s(d.form), s(d.ip), s(d.list)]);
    return ContentService.createTextOutput(JSON.stringify({ ok: true, sheet: book.getUrl() }))
      .setMimeType(ContentService.MimeType.JSON);
  } finally {
    lock.releaseLock();
  }
}

function getBook_() {
  var book = SpreadsheetApp.getActiveSpreadsheet();
  if (book) return book;
  var props = PropertiesService.getScriptProperties();
  var id = props.getProperty('SHEET_ID');
  if (id) {
    try { return SpreadsheetApp.openById(id); } catch (err) {}
  }
  book = SpreadsheetApp.create('CF7 Spam Blocker ブロックログ');
  props.setProperty('SHEET_ID', book.getId());
  return book;
}
GAS;
	}

	public static function handle_remove_site() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_remove_site' );

		$id      = isset( $_POST['site_id'] ) ? sanitize_text_field( wp_unslash( $_POST['site_id'] ) ) : '';
		$removed = CF7SB_Blocklist::remove_site( $id );
		if ( is_wp_error( $removed ) ) {
			set_transient( 'cf7sb_last_error_' . get_current_user_id(), $removed->get_error_message(), MINUTE_IN_SECONDS );
			self::redirect_back( 'site_remove_failed', 'sites' );
		}

		self::redirect_back( 'site_removed', 'sites' );
	}

	public static function handle_refresh() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_refresh' );

		$refreshed = CF7SB_Blocklist::refresh();
		if ( is_wp_error( $refreshed ) ) {
			set_transient( 'cf7sb_last_error_' . get_current_user_id(), $refreshed->get_error_message(), MINUTE_IN_SECONDS );
			self::redirect_back( 'refresh_failed', 'blocklist' );
		}

		self::redirect_back( 'refreshed', 'blocklist' );
	}

	/**
	 * このサイトを中央サーバーにする（かんたんセットアップ）。
	 */
	public static function handle_enable_server() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_enable_server' );

		CF7SB_Server::enable();
		self::redirect_back( 'server_enabled', 'setup' );
	}

	public static function handle_disable_server() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( '権限がありません。' );
		}
		check_admin_referer( 'cf7sb_disable_server' );

		CF7SB_Server::disable();
		self::redirect_back( 'server_disabled', 'setup' );
	}

	/**
	 * セットアップコード（URL＋キーをまとめた文字列）の生成と復元。
	 * 形式: CF7SB1:<base64({"url":"...","key":"..."})>
	 */
	public static function encode_setup_code( $url, $key ) {
		return 'CF7SB1:' . base64_encode( wp_json_encode( array( 'url' => $url, 'key' => $key ) ) );
	}

	private static function decode_setup_code( $code ) {
		if ( 0 !== strpos( $code, 'CF7SB1:' ) ) {
			return null;
		}
		$json = base64_decode( substr( $code, 7 ), true );
		if ( false === $json ) {
			return null;
		}
		$data = json_decode( $json, true );
		if ( ! is_array( $data ) || empty( $data['url'] ) || ! isset( $data['key'] ) ) {
			return null;
		}
		$url = esc_url_raw( $data['url'] );
		if ( '' === $url ) {
			return null;
		}
		return array(
			'url' => $url,
			'key' => sanitize_text_field( $data['key'] ),
		);
	}

	private static function textarea_to_array( $text ) {
		return CF7SB_Blocklist::sanitize_lines( preg_split( '/\r\n|\r|\n/', (string) $text ) );
	}

	public static function notices() {
		if ( empty( $_GET['cf7sb_notice'] ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$notice = sanitize_key( wp_unslash( $_GET['cf7sb_notice'] ) );
		$error  = get_transient( 'cf7sb_last_error_' . get_current_user_id() );
		delete_transient( 'cf7sb_last_error_' . get_current_user_id() );

		$messages = array(
			'settings_saved'  => array( 'success', '接続設定を保存しました。' ),
			'blocklist_saved' => array( 'success', 'ブロックリストを中央サーバーに保存しました。同じリストを参照する全サイトに即時反映されます。' ),
			'refreshed'       => array( 'success', 'ブロックリストを再取得しました。' ),
			'server_enabled'  => array( 'success', 'このサイトを中央サーバーにしました。他のサイトは、下の「セットアップコード」を貼り付けるだけで接続できます。' ),
			'server_disabled' => array( 'success', '中央サーバー機能を停止しました（保存済みのリストデータは残っています）。' ),
			'logs_cleared'    => array( 'success', 'ブロックログを消去しました。' ),
			'sheet_saved'     => array( 'success', 'スプレッドシートと連携しました。テスト行を1行追記しています（「スプレッドシートを開く」で確認できます）。' ),
			'sheet_removed'   => array( 'success', 'スプレッドシート連携を解除しました（シートに記録済みの行はそのまま残ります）。' ),
			'sheet_test_ok'   => array( 'success', 'テスト送信に成功しました。スプレッドシートに1行追記しています。' ),
			'sheet_test_failed' => array( 'error', 'テスト送信に失敗しました。' . ( $error ? '（' . $error . '）' : '' ) ),
			'sheet_invalid'   => array( 'error', 'スプレッドシートと連携できませんでした。' . ( $error ? '（' . $error . '）' : '' ) ),
			'site_removed'    => array( 'success', 'サイトの記録を削除しました（そのサイトが次にリストを取得すると再び表示されます）。' ),
			'site_remove_failed' => array( 'error', 'サイトの記録を削除できませんでした。' . ( $error ? '（' . $error . '）' : '' ) ),
			'logs_clear_failed' => array( 'error', 'ブロックログを消去できませんでした。' . ( $error ? '（' . $error . '）' : '' ) ),
			'push_failed'     => array( 'error', 'ブロックリストの保存に失敗しました。' . ( $error ? '（' . $error . '）' : '' ) ),
			'code_invalid'    => array( 'error', 'セットアップコードを読み取れませんでした。コピー元のサイトで表示されたコードを、そのまま全部貼り付けてください。' ),
			'refresh_failed'  => array( 'error', 'ブロックリストの取得に失敗しました。' . ( $error ? '（' . $error . '）' : '' ) ),
		);

		if ( ! isset( $messages[ $notice ] ) ) {
			return;
		}

		printf(
			'<div class="notice notice-%s is-dismissible"><p>%s</p></div>',
			esc_attr( $messages[ $notice ][0] ),
			esc_html( $messages[ $notice ][1] )
		);
	}

	public static function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$settings = CF7SB_Blocklist::get_settings();

		// 表示するタブ（未指定時は、未設定サイトならセットアップ、設定済みならブロック設定）
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : '';
		if ( ! in_array( $tab, array( 'setup', 'connection', 'blocklist', 'checker', 'rules', 'log', 'sites' ), true ) ) {
			$tab = ( '' === $settings['url'] ) ? 'setup' : 'blocklist';
		}

		// ブロック設定タブを開いたら常に最新を取得（「今すぐ再取得」ボタンの代わり）
		if ( in_array( $tab, array( 'blocklist', 'checker' ), true ) && '' !== $settings['url'] ) {
			CF7SB_Blocklist::refresh();
		}

		$stored    = get_option( CF7SB_Blocklist::OPTION_LIST, array() );
		$list      = CF7SB_Blocklist::get();
		$is_server = CF7SB_Server::is_enabled();
		$is_client = ( ! $is_server && '' !== $settings['url'] );
		// 中央サーバーのみ編集可能。接続サイトは閲覧のみで自動同期される。未設定サイト（単体利用）は編集可能
		$can_edit  = ! $is_client && ( '' !== $settings['key'] || '' === $settings['url'] );

		$fetched_at = ! empty( $stored['fetched_at'] )
			? wp_date( 'Y-m-d H:i:s', $stored['fetched_at'] )
			: '未取得';
		$fetch_error = ! empty( $stored['error'] ) ? $stored['error'] : '';

		// 直前の保存が失敗していた場合は、入力していた内容をフォームに復元する
		$pending       = get_transient( 'cf7sb_pending_input_' . get_current_user_id() );
		$has_pending   = is_array( $pending );
		$domains_text  = implode( "\n", $list['domains'] );
		$emails_text   = implode( "\n", $list['emails'] );
		$keywords_text = implode( "\n", $list['keywords'] );
		$patterns_text = implode( "\n", $list['patterns'] );
		$message_text  = CF7SB_Blocklist::get_message();
		if ( $has_pending ) {
			delete_transient( 'cf7sb_pending_input_' . get_current_user_id() );
			$domains_text  = isset( $pending['domains'] ) ? $pending['domains'] : $domains_text;
			$emails_text   = isset( $pending['emails'] ) ? $pending['emails'] : $emails_text;
			$keywords_text = isset( $pending['keywords'] ) ? $pending['keywords'] : $keywords_text;
			$patterns_text = isset( $pending['patterns'] ) ? $pending['patterns'] : $patterns_text;
			$message_text  = isset( $pending['message'] ) ? $pending['message'] : $message_text;
			if ( isset( $pending['block_domains'] ) ) {
				$list['block_domains'] = (bool) $pending['block_domains'];
			}
			if ( isset( $pending['block_emails'] ) ) {
				$list['block_emails'] = (bool) $pending['block_emails'];
			}
			if ( isset( $pending['block_keywords'] ) ) {
				$list['block_keywords'] = (bool) $pending['block_keywords'];
			}
			if ( isset( $pending['block_uuid'] ) ) {
				$list['block_uuid'] = (bool) $pending['block_uuid'];
			}
			if ( isset( $pending['block_link'] ) ) {
				$list['block_link'] = (bool) $pending['block_link'];
			}
			if ( isset( $pending['block_sales'] ) ) {
				$list['block_sales'] = (bool) $pending['block_sales'];
			}
			if ( isset( $pending['block_partner'] ) ) {
				$list['block_partner'] = (bool) $pending['block_partner'];
			}
		}

		// 誤設定防止: 中央サーバー以外のサイトでは、接続済みならURL・キーは閲覧のみ
		$conn_locked = $is_client;

		$base_url = admin_url( 'admin.php?page=cf7sb' );
		?>
		<div class="wrap">
			<h1>
				CF7 Spam Blocker
				<span style="font-size:13px; font-weight:normal; color:#646970; vertical-align:middle;">v<?php echo esc_html( CF7SB_VERSION ); ?></span>
			</h1>

			<h2 class="nav-tab-wrapper" style="margin-bottom:1.2em;">
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'setup', $base_url ) ); ?>" class="nav-tab <?php echo 'setup' === $tab ? 'nav-tab-active' : ''; ?>">初期セットアップ</a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'connection', $base_url ) ); ?>" class="nav-tab <?php echo 'connection' === $tab ? 'nav-tab-active' : ''; ?>">接続設定</a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'blocklist', $base_url ) ); ?>" class="nav-tab <?php echo 'blocklist' === $tab ? 'nav-tab-active' : ''; ?>">ブロック設定</a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'checker', $base_url ) ); ?>" class="nav-tab <?php echo 'checker' === $tab ? 'nav-tab-active' : ''; ?>">判定チェッカー</a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'rules', $base_url ) ); ?>" class="nav-tab <?php echo 'rules' === $tab ? 'nav-tab-active' : ''; ?>">内蔵ルール</a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'log', $base_url ) ); ?>" class="nav-tab <?php echo 'log' === $tab ? 'nav-tab-active' : ''; ?>">ブロックログ</a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'sites', $base_url ) ); ?>" class="nav-tab <?php echo 'sites' === $tab ? 'nav-tab-active' : ''; ?>">接続サイト</a>
			</h2>

			<?php if ( 'setup' === $tab ) : ?>

			<?php if ( CF7SB_Server::is_enabled() ) : ?>
				<div style="padding:1em 1.4em; background:#fff; border-left:4px solid #00a32a; box-shadow:0 1px 1px rgba(0,0,0,.04); max-width:800px; margin-bottom:1em;">
					<p style="margin:0 0 0.6em; font-size:1.05em;"><span class="dashicons dashicons-yes-alt" style="color:#00a32a; vertical-align:text-bottom;"></span> <strong>このサイトは中央サーバーです。</strong>ブロックリストはこのサイトに保管され、接続した全サイトに配信されます。</p>
					<p style="margin:0 0 0.4em;"><strong>他のサイトを追加する手順（コピペ1回）</strong></p>
					<ol style="margin:0 0 1em;">
						<li>新しいサイトにこのプラグインをインストール・有効化</li>
						<li>下のセットアップコードをコピーし、新しいサイトの「接続設定」タブの「セットアップコード」欄に貼り付けて保存</li>
					</ol>
					<input type="text" readonly id="cf7sb_setup_code_out" class="large-text code"
						value="<?php echo esc_attr( self::encode_setup_code( $settings['url'], $settings['key'] ) ); ?>"
						onclick="this.select();">
					<button type="button" class="button button-primary" id="cf7sb_code_copy" style="margin-top:6px;">セットアップコードをコピー</button>
					<p class="description" style="margin:0.8em 0 0;">
						配信URL: <code><?php echo esc_html( $settings['url'] ); ?></code><br>
						動作確認: フォームのメール欄に拒否ドメインのアドレスを入力して送信し、「<?php echo esc_html( $message_text ); ?>」と表示されればOKです。
					</p>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin:0.8em 0 0;">
						<?php wp_nonce_field( 'cf7sb_disable_server' ); ?>
						<input type="hidden" name="action" value="cf7sb_disable_server">
						<button type="submit" class="button button-link-delete" onclick="return confirm('中央サーバー機能を停止しますか？（リストのデータは残ります）');">中央サーバーを停止する</button>
					</form>
				</div>
			<?php else : ?>
				<div style="padding:1em 1.4em; background:#fff; border-left:4px solid #2271b1; box-shadow:0 1px 1px rgba(0,0,0,.04); max-width:800px; margin-bottom:1em;">
					<p style="margin:0 0 0.4em;"><strong>1サイト目（ブロックリストの保管場所にするサイト）:</strong></p>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin:0 0 0.8em;">
						<?php wp_nonce_field( 'cf7sb_enable_server' ); ?>
						<input type="hidden" name="action" value="cf7sb_enable_server">
						<button type="submit" class="button button-primary button-hero">このサイトを中央サーバーにする</button>
					</form>
					<p class="description" style="margin:0 0 1em;">ボタンを押すだけで完了します。このサイトのWordPress内にリストが保管され、秘密キーと接続設定も自動で整います。</p>
					<p style="margin:0 0 0.4em;"><strong>2サイト目以降:</strong></p>
					<p class="description" style="margin:0;">中央サーバーにしたサイトの「初期セットアップ」タブでセットアップコードをコピーし、このサイトの「接続設定」タブに貼り付けて保存するだけです。</p>
				</div>
			<?php endif; ?>

			<?php endif; ?>

			<?php if ( 'connection' === $tab ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<?php wp_nonce_field( 'cf7sb_save_settings' ); ?>
				<input type="hidden" name="action" value="cf7sb_save_settings">
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="cf7sb_url">ブロックリストURL</label></th>
						<td>
							<input type="url" id="cf7sb_url" name="cf7sb_url" class="regular-text code"
								value="<?php echo esc_attr( $settings['url'] ); ?>"
								placeholder="https://example.com/wp-json/cf7sb/v1/list?list=default"
								<?php echo $conn_locked ? 'readonly style="background:#f0f0f1;"' : ''; ?>>
							<?php if ( $conn_locked ) : ?>
								<p class="description">誤設定防止のため閲覧のみです。変更する場合は、中央サーバーのサイトでコピーした<strong>セットアップコードを下に貼り付けて保存</strong>してください。</p>
							<?php else : ?>
								<p class="description">中央サーバーの配信URL。<code>?list=会社A</code> のようにリスト名を変えると、サイトごとに別のリストを共有できます。</p>
							<?php endif; ?>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="cf7sb_key">書き込み用秘密キー</label></th>
						<td>
							<input type="password" id="cf7sb_key" name="cf7sb_key" class="regular-text"
								value="<?php echo esc_attr( $settings['key'] ); ?>" autocomplete="new-password"
								<?php echo $conn_locked ? 'readonly style="background:#f0f0f1;"' : ''; ?>>
							<button type="button" class="button" id="cf7sb_key_toggle">表示</button>
							<button type="button" class="button" id="cf7sb_key_copy">コピー</button>
							<?php if ( $conn_locked ) : ?>
								<p class="description">誤設定防止のため閲覧のみです（セットアップコードの貼り付けでのみ変更できます）。</p>
							<?php else : ?>
								<p class="description">中央サーバーの秘密キー。空の場合、このサイトからは閲覧のみ（編集不可）になります。</p>
							<?php endif; ?>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="cf7sb_setup_code">セットアップコード</label></th>
						<td>
							<?php if ( '' !== $settings['url'] ) : ?>
								<input type="text" readonly id="cf7sb_setup_code_out" class="large-text code"
									value="<?php echo esc_attr( self::encode_setup_code( $settings['url'], $settings['key'] ) ); ?>"
									onclick="this.select();">
								<button type="button" class="button" id="cf7sb_code_copy" style="margin-top:4px;">このサイトの設定をコピー</button>
								<p class="description">2サイト目以降では、このコードを新しいサイトの「セットアップコード」欄に貼り付けて保存するだけで、URLと秘密キーが一括設定されます。</p>
							<?php endif; ?>
							<input type="text" id="cf7sb_setup_code" name="cf7sb_setup_code" class="large-text code"
								placeholder="別のサイトでコピーしたコードをここに貼り付けて「接続設定を保存」" autocomplete="off"
								<?php echo ( '' !== $settings['url'] ) ? 'style="margin-top:8px;"' : ''; ?>>
						</td>
					</tr>
				</table>
				<?php submit_button( '接続設定を保存' ); ?>
			</form>
			<?php endif; ?>

			<?php if ( 'blocklist' === $tab ) : ?>
			<p>
				最終取得: <strong><?php echo esc_html( $fetched_at ); ?></strong>
				（拒否ドメイン <?php echo count( $list['domains'] ); ?> 件 / 拒否メールアドレス <?php echo count( $list['emails'] ); ?> 件 / 拒否文字列 <?php echo count( $list['keywords'] ); ?> 件 / 拒否パターン <?php echo count( $list['patterns'] ); ?> 件）
				<?php if ( $fetch_error ) : ?>
					<span style="color:#b32d2e;">取得エラー: <?php echo esc_html( $fetch_error ); ?>（前回取得分で動作中）</span>
				<?php endif; ?>
			</p>

			<?php if ( $fetch_error && $settings['url'] && ! CF7SB_Server::is_enabled() ) : ?>
				<div class="notice notice-warning inline" style="max-width:800px;">
					<p>
						中央サーバー（<code><?php echo esc_html( wp_parse_url( $settings['url'], PHP_URL_HOST ) ); ?></code>）側の問題の可能性があります。
						このサイトは別サーバーのため自動修復できません。<strong>中央サーバーと同じサイトの管理画面</strong>を開いて問題を解消してから、このタブを開き直してください。
					</p>
				</div>
			<?php endif; ?>

			<?php if ( $has_pending ) : ?>
				<div class="notice notice-warning inline"><p><span class="dashicons dashicons-warning" style="color:#dba617; vertical-align:text-bottom;"></span> <strong>下の入力内容はまだ保存されていません。</strong>直前の保存が失敗したため、入力を復元して表示しています。上のエラーの原因を解消してから、もう一度「ブロックリストを保存」を押してください。</p></div>
			<?php endif; ?>

			<?php if ( $is_client ) : ?>
				<div class="notice notice-info inline" style="max-width:800px;">
					<p>
						<span class="dashicons dashicons-info" style="color:#2271b1; vertical-align:text-bottom;"></span>
						<strong>このサイトは接続サイトです。</strong>
						ブロック設定や各フィルターのON/OFFは中央サーバー（<code><?php echo esc_html( wp_parse_url( $settings['url'], PHP_URL_HOST ) ); ?></code>）でのみ変更可能です。
						中央サーバーで設定した内容が自動的にこのサイトにも反映されます（この画面では閲覧のみ可能です）。
					</p>
				</div>
			<?php elseif ( ! $can_edit ) : ?>
				<div class="notice notice-info inline"><p>書き込み用秘密キーが未設定のため、このサイトからは編集できません（自動取得は動作します）。</p></div>
			<?php endif; ?>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" id="cf7sb_blocklist_form" data-pending="<?php echo $has_pending ? '1' : '0'; ?>">
				<?php wp_nonce_field( 'cf7sb_save_blocklist' ); ?>
				<input type="hidden" name="action" value="cf7sb_save_blocklist">
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="cf7sb_block_message">ブロック時のメッセージ（全サイト共通）</label></th>
						<td>
							<input type="text" id="cf7sb_block_message" name="cf7sb_block_message" class="large-text"
								value="<?php echo esc_attr( $message_text ); ?>" <?php disabled( ! $can_edit ); ?>>
							<p class="description">ブロックした相手の画面に表示される文言です。どのサイトで変更しても全サイトに反映されます。</p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="cf7sb_domains">拒否ドメイン</label></th>
						<td>
							<label style="display:inline-block; margin-bottom:8px; font-weight:600;">
								<input type="checkbox" name="cf7sb_block_domains" value="1"
									<?php checked( $list['block_domains'] ); ?> <?php disabled( ! $can_edit ); ?>>
								拒否ドメインを有効にする（全サイト共通）
							</label>
							<textarea id="cf7sb_domains" name="cf7sb_domains" rows="8" class="large-text code cf7sb-taglist"
								data-cf7sb-label="拒否ドメイン" <?php disabled( ! $can_edit ); ?>><?php echo esc_textarea( $domains_text ); ?></textarea>
							<p class="description">
								<strong>会社のメールアドレス（独自ドメイン）から送ってくる相手に。</strong>
								@より後ろ（例: <code>spam.com</code>）を登録すると、そのドメインのメールアドレスからの送信や、本文にそのドメインが書かれた送信をブロックします。チェックを外すと設定を残したまま無効化できます。
							</p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="cf7sb_emails">拒否メールアドレス</label></th>
						<td>
							<label style="display:inline-block; margin-bottom:8px; font-weight:600;">
								<input type="checkbox" name="cf7sb_block_emails" value="1"
									<?php checked( $list['block_emails'] ); ?> <?php disabled( ! $can_edit ); ?>>
								拒否メールアドレスを有効にする（全サイト共通）
							</label>
							<textarea id="cf7sb_emails" name="cf7sb_emails" rows="8" class="large-text code cf7sb-taglist"
								data-cf7sb-label="拒否メールアドレス" <?php disabled( ! $can_edit ); ?>><?php echo esc_textarea( $emails_text ); ?></textarea>
							<p class="description">
								<strong>gmail.com などフリーメールから送ってくる相手に。</strong>
								アドレス単位（例: <code>spam@gmail.com</code>）で登録します。ドメインごと拒否すると、同じフリーメールを使う正当な問い合わせまで止まってしまうためです。チェックを外すと設定を残したまま無効化できます。
							</p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="cf7sb_keywords">拒否文字列</label></th>
						<td>
							<label style="display:inline-block; margin-bottom:8px; font-weight:600;">
								<input type="checkbox" name="cf7sb_block_keywords" value="1"
									<?php checked( $list['block_keywords'] ); ?> <?php disabled( ! $can_edit ); ?>>
								拒否文字列を有効にする（全サイト共通）
							</label>
							<textarea id="cf7sb_keywords" name="cf7sb_keywords" rows="8" class="large-text code cf7sb-taglist"
								data-cf7sb-label="拒否文字列" <?php disabled( ! $can_edit ); ?>><?php echo esc_textarea( $keywords_text ); ?></textarea>
							<p class="description">
								<strong>決まった会社名・サービス名を名乗って何度も送ってくる相手に。</strong>
								本文にこの言葉が含まれていればブロックします。（例: 株式会社スパム商事）。チェックを外すと設定を残したまま無効化できます。
							</p>
						</td>
					</tr>
					<tr>
						<th scope="row">内蔵ルール</th>
						<td>
							<label>
								<input type="checkbox" name="cf7sb_block_uuid" value="1"
									<?php checked( $list['block_uuid'] ); ?> <?php disabled( ! $can_edit ); ?>>
								UUID形式の管理番号をブロックする（推奨・全サイト共通）
							</label>
							<p class="description">「管理番号: 08ffb4e6-…」のような英数字IDつきの定型迷惑メールをブロックします。ONのままで問題ありません。</p>
							<label style="display:block; margin-top:0.8em;">
								<input type="checkbox" name="cf7sb_block_link" value="1"
									<?php checked( $list['block_link'] ); ?> <?php disabled( ! $can_edit ); ?>>
								相互リンクフィルター（全サイト共通）
							</label>
							<p class="description">「相互リンクしませんか」「貴社サイトで紹介してもらえませんか」といったリンク設置依頼の営業メールを自動判定でブロックします。</p>
							<label style="display:block; margin-top:0.8em;">
								<input type="checkbox" name="cf7sb_block_sales" value="1"
									<?php checked( $list['block_sales'] ); ?> <?php disabled( ! $can_edit ); ?>>
								営業メールフィルター（全サイト共通）
							</label>
							<p class="description">「配信停止はこちら」「ご興味がございましたら」「ご提案させていただきたく」や商談予約URLなどを含む営業メールを自動判定でブロックします。</p>
							<label style="display:block; margin-top:0.8em;">
								<input type="checkbox" name="cf7sb_block_partner" value="1"
									<?php checked( $list['block_partner'] ); ?> <?php disabled( ! $can_edit ); ?>>
								外注・パートナーフィルター（全サイト共通）
							</label>
							<p class="description">「外部パートナーとして」「外注先として」「ポートフォリオ」「お力添えできれば」など、外注・協業・フリーランス案件獲得の売り込みメールを自動判定でブロックします。</p>
							<p class="description" style="margin-top:0.8em;">いずれのフィルターも、複数の条件がそろったときだけ反応するため正当な問い合わせは通過します。判定の内訳は「判定チェッカー」タブで確認できます。</p>
						</td>
					</tr>
				</table>

				<details style="margin:0.5em 0 1em;" <?php echo $list['patterns'] ? 'open' : ''; ?>>
					<summary style="cursor:pointer; color:#2271b1;">上級者向け設定（拒否パターン・正規表現）</summary>
					<table class="form-table" role="presentation">
						<tr>
							<th scope="row"><label for="cf7sb_patterns">拒否パターン（正規表現）</label></th>
							<td>
								<textarea id="cf7sb_patterns" name="cf7sb_patterns" rows="6" class="large-text code cf7sb-taglist"
									data-cf7sb-label="拒否パターン（正規表現）" <?php disabled( ! $can_edit ); ?>><?php echo esc_textarea( $patterns_text ); ?></textarea>
								<p class="description">すべての入力欄を正規表現で判定します。デリミタ不要・大文字小文字は区別しません。例（スペースを挟んだドメイン偽装）: <code>spam\s*\.\s*co\s*\.\s*jp</code></p>
							</td>
						</tr>
					</table>
				</details>
				<?php if ( $can_edit ) : ?>
					<?php submit_button( 'ブロックリストを保存（全サイトに反映）' ); ?>
				<?php endif; ?>
			</form>
			<?php endif; ?>

			<?php if ( 'checker' === $tab ) :
				$chk_email = '';
				$chk_body  = '';
				$chk_ran   = false;
				if ( isset( $_POST['cf7sb_check'] ) && check_admin_referer( 'cf7sb_checker' ) ) {
					$chk_ran   = true;
					$chk_email = trim( sanitize_text_field( wp_unslash( isset( $_POST['chk_email'] ) ? $_POST['chk_email'] : '' ) ) );
					$chk_body  = trim( (string) wp_unslash( isset( $_POST['chk_body'] ) ? $_POST['chk_body'] : '' ) );
				}

				// 実際の送信とまったく同じ判定関数を使う（メール欄の判定→本文の判定の順）
				$email_hit = ( $chk_ran && '' !== $chk_email )
					? ( CF7SB_Validator::detect_email_block( $chk_email ) ?: CF7SB_Validator::detect_pattern( $chk_email ) )
					: null;
				$body_hit = ( $chk_ran && '' !== $chk_body ) ? CF7SB_Validator::detect_text_block( $chk_body ) : null;
				$overall  = $email_hit ? $email_hit : $body_hit;

				// 該当箇所を前後の文脈つきで表示する（表示専用）
				$chk_context = function ( $text, $matched ) {
					if ( '' === (string) $matched || '' === (string) $text ) {
						return '&mdash;';
					}
					$pos = mb_stripos( $text, $matched );
					if ( false === $pos ) {
						return '<code>' . esc_html( $matched ) . '</code>';
					}
					$len  = mb_strlen( $matched );
					$tidy = function ( $part ) {
						return preg_replace( '/\s+/u', ' ', $part );
					};
					return ( $pos > 20 ? '&hellip;' : '' )
						. esc_html( $tidy( mb_substr( $text, max( 0, $pos - 20 ), min( 20, $pos ) ) ) )
						. '<mark>' . esc_html( $tidy( mb_substr( $text, $pos, $len ) ) ) . '</mark>'
						. esc_html( $tidy( mb_substr( $text, $pos + $len, 20 ) ) )
						. ( mb_strlen( $text ) > $pos + $len + 20 ? '&hellip;' : '' );
				};
			?>
				<p>
					受信した迷惑メールの本文を貼り付けると、現在のブロックリストで<strong>ブロックされるか・通過するか</strong>を事前に確認できます。<br>
					実際の送信とまったく同じ判定ロジックを使います（リスト最終取得: <?php echo esc_html( $fetched_at ); ?>）。ここでの確認はブロックログには記録されません。
				</p>

				<form method="post" action="<?php echo esc_url( add_query_arg( 'tab', 'checker', $base_url ) ); ?>">
					<?php wp_nonce_field( 'cf7sb_checker' ); ?>
					<table class="form-table">
						<tr>
							<th scope="row"><label for="chk_email">メールアドレス欄（任意）</label></th>
							<td>
								<input type="text" id="chk_email" name="chk_email" class="regular-text" value="<?php echo esc_attr( $chk_email ); ?>" placeholder="例: aaa@spam.com">
								<p class="description">フォームのメールアドレス欄に入力された想定の値（拒否メールアドレス・拒否ドメインの判定を確認できます）。</p>
							</td>
						</tr>
						<tr>
							<th scope="row"><label for="chk_body">本文</label></th>
							<td><textarea id="chk_body" name="chk_body" rows="12" class="large-text code" placeholder="判定したいメール本文を貼り付けてください"><?php echo esc_textarea( $chk_body ); ?></textarea></td>
						</tr>
					</table>
					<p><button type="submit" name="cf7sb_check" value="1" class="button button-primary">判定する</button></p>
				</form>

				<?php if ( $chk_ran && '' === $chk_email && '' === $chk_body ) : ?>
					<div class="notice notice-warning inline"><p>本文またはメールアドレスを入力してください。</p></div>
				<?php elseif ( $chk_ran ) : ?>

					<?php if ( $overall ) : ?>
						<div style="border:2px solid #d63638; background:#fcf0f1; padding:12px 16px; margin:0 0 1.4em; font-size:14px;">
							<span class="dashicons dashicons-dismiss" style="color:#d63638; vertical-align:middle;"></span>
							<strong>ブロックされます</strong>
							&mdash; 理由: <strong><?php echo esc_html( CF7SB_Blocklist::rule_label( $overall['rule'] ) ); ?></strong>
							／ 一致: <code><?php echo esc_html( $overall['matched'] ); ?></code>
							／ 該当欄: <?php echo $email_hit ? 'メールアドレス欄' : '本文'; ?>
						</div>
					<?php else : ?>
						<div style="border:2px solid #00a32a; background:#edfaef; padding:12px 16px; margin:0 0 1.4em; font-size:14px;">
							<span class="dashicons dashicons-yes-alt" style="color:#00a32a; vertical-align:middle;"></span>
							<strong>通過します</strong> &mdash; 現在のブロックリスト・内蔵ルールのいずれにも該当しません。
						</div>
					<?php endif; ?>

					<?php if ( '' !== $chk_email ) : ?>
						<h2 style="margin-bottom:0.4em;">メールアドレス欄の照合結果</h2>
						<table class="widefat striped" style="max-width:960px; margin-bottom:1.6em;">
							<thead><tr><th style="width:260px;">ルール</th><th style="width:110px;">結果</th><th>一致した登録</th></tr></thead>
							<tbody>
								<?php
								$mail_lower = strtolower( $chk_email );
								$hit_emails = array();
								foreach ( $list['emails'] as $needle ) {
									if ( strtolower( trim( $needle ) ) === $mail_lower ) {
										$hit_emails[] = $needle;
									}
								}
								$hit_domains = array();
								foreach ( $list['domains'] as $needle ) {
									if ( preg_match( '/@([a-z0-9\-]+\.)*' . preg_quote( strtolower( $needle ), '/' ) . '$/i', $mail_lower ) ) {
										$hit_domains[] = $needle;
									}
								}
								$mail_pattern = CF7SB_Validator::detect_pattern( $chk_email );
								$mail_rows    = array(
									array( '拒否メールアドレス（完全一致・' . count( $list['emails'] ) . '件登録）', $hit_emails, $list['block_emails'] ),
									array( '拒否ドメイン（サブドメイン含む・' . count( $list['domains'] ) . '件登録）', $hit_domains, $list['block_domains'] ),
									array( '拒否パターン・UUID管理番号', $mail_pattern ? array( $mail_pattern['matched'] ) : array(), true ),
								);
								foreach ( $mail_rows as $mail_row ) :
									list( $row_label, $row_hits, $row_enabled ) = $mail_row;
								?>
									<tr>
										<td><?php echo esc_html( $row_label ); ?><?php if ( ! $row_enabled ) : ?> <span style="color:#8c8f94;">（無効）</span><?php endif; ?></td>
										<td>
											<?php
											if ( $row_hits && $row_enabled ) {
												echo '<span style="color:#d63638; font-weight:600;">一致</span>';
											} elseif ( $row_hits ) {
												echo '<span style="color:#8c8f94;">一致（無効のため対象外）</span>';
											} else {
												echo '<span style="color:#00a32a;">該当なし</span>';
											}
											?>
										</td>
										<td><?php echo $row_hits ? '<code>' . implode( '</code> <code>', array_map( 'esc_html', $row_hits ) ) . '</code>' : '&mdash;'; ?></td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					<?php endif; ?>

					<?php if ( '' !== $chk_body ) : ?>
						<h2 style="margin-bottom:0.4em;">本文の照合結果</h2>
						<p class="description" style="margin-top:0;">実際の判定は上の行から順に行われ、最初に一致したルールが理由として記録されます。</p>
						<table class="widefat striped" style="max-width:960px; margin-bottom:1.6em;">
							<thead><tr><th style="width:260px;">ルール</th><th style="width:110px;">結果</th><th>該当箇所</th></tr></thead>
							<tbody>
								<?php
								$body_cats = array(
									array( '拒否ドメイン', $list['domains'], $list['block_domains'] ),
									array( '拒否メールアドレス', $list['emails'], $list['block_emails'] ),
									array( '拒否文字列', $list['keywords'], $list['block_keywords'] ),
								);
								foreach ( $body_cats as $body_cat ) :
									list( $cat_label, $cat_needles, $cat_enabled ) = $body_cat;
									$cat_hits = array();
									foreach ( $cat_needles as $needle ) {
										if ( '' !== $needle && false !== mb_stripos( $chk_body, $needle ) ) {
											$cat_hits[] = $needle;
										}
									}
								?>
									<tr>
										<td><?php echo esc_html( $cat_label . '（' . count( $cat_needles ) . '件登録）' ); ?><?php if ( ! $cat_enabled ) : ?> <span style="color:#8c8f94;">（無効）</span><?php endif; ?></td>
										<td>
											<?php
											if ( $cat_hits && $cat_enabled ) {
												echo '<span style="color:#d63638; font-weight:600;">一致</span>';
											} elseif ( $cat_hits ) {
												echo '<span style="color:#8c8f94;">一致（無効のため対象外）</span>';
											} else {
												echo '<span style="color:#00a32a;">該当なし</span>';
											}
											?>
										</td>
										<td>
											<?php
											if ( $cat_hits ) {
												foreach ( $cat_hits as $cat_hit ) {
													echo '<div><code>' . esc_html( $cat_hit ) . '</code> ： ' . $chk_context( $chk_body, $cat_hit ) . '</div>';
												}
											} else {
												echo '&mdash;';
											}
											?>
										</td>
									</tr>
								<?php endforeach; ?>
								<?php
								$uuid_hit = '';
								if ( preg_match( CF7SB_Blocklist::wrap_pattern( CF7SB_Blocklist::UUID_PATTERN ), $chk_body, $uuid_m ) ) {
									$uuid_hit = $uuid_m[0];
								}
								?>
								<tr>
									<td>内蔵: UUID管理番号（<?php echo $list['block_uuid'] ? '有効' : '<span style="color:#8c8f94;">無効</span>'; ?>）</td>
									<td>
										<?php
										if ( '' !== $uuid_hit && $list['block_uuid'] ) {
											echo '<span style="color:#d63638; font-weight:600;">一致</span>';
										} elseif ( '' !== $uuid_hit ) {
											echo '<span style="color:#8c8f94;">一致（無効のため対象外）</span>';
										} else {
											echo '<span style="color:#00a32a;">該当なし</span>';
										}
										?>
									</td>
									<td><?php echo '' !== $uuid_hit ? $chk_context( $chk_body, $uuid_hit ) : '&mdash;'; ?></td>
								</tr>
								<?php
								$pattern_hits = array();
								foreach ( $list['patterns'] as $chk_pattern ) {
									if ( 1 === @preg_match( CF7SB_Blocklist::wrap_pattern( $chk_pattern ), $chk_body, $pat_m ) ) {
										$pattern_hits[] = array( $chk_pattern, $pat_m[0] );
									}
								}
								?>
								<tr>
									<td>拒否パターン（正規表現・<?php echo count( $list['patterns'] ); ?>件登録）</td>
									<td><?php echo $pattern_hits ? '<span style="color:#d63638; font-weight:600;">一致</span>' : '<span style="color:#00a32a;">該当なし</span>'; ?></td>
									<td>
										<?php
										if ( $pattern_hits ) {
											foreach ( $pattern_hits as $pattern_hit ) {
												echo '<div><code>' . esc_html( $pattern_hit[0] ) . '</code> ： ' . $chk_context( $chk_body, $pattern_hit[1] ) . '</div>';
											}
										} else {
											echo '&mdash;';
										}
										?>
									</td>
								</tr>
							</tbody>
						</table>

						<?php $chk_bd = CF7SB_Validator::filter_breakdown( $chk_body ); ?>
						<h2 style="margin-bottom:0.4em;">内蔵フィルターのスコア内訳</h2>
						<table class="widefat striped" style="max-width:960px;">
							<thead><tr><th>シグナル</th><th style="width:70px; text-align:center;">加点</th><th style="width:44%;">該当箇所</th></tr></thead>
							<tbody>
								<?php foreach ( $chk_bd['rows'] as $bd_row ) : ?>
									<tr>
										<td><?php echo esc_html( $bd_row['label'] ); ?></td>
										<td style="text-align:center;"><?php echo '' !== $bd_row['matched'] ? '<strong>+' . (int) $bd_row['points'] . '</strong>' : '<span style="color:#8c8f94;">0</span>'; ?></td>
										<td><?php echo '' !== $bd_row['matched'] ? $chk_context( $chk_body, $bd_row['matched'] ) : '&mdash;'; ?></td>
									</tr>
								<?php endforeach; ?>
							</tbody>
							<tfoot>
								<tr>
									<th style="font-size:14px;">合計</th>
									<th style="text-align:center; font-size:14px;"><?php echo (int) $chk_bd['score']; ?>点</th>
									<th style="font-weight:normal;">
										<?php
										$chk_filters = array(
											array( '相互リンクフィルター', $list['block_link'], $chk_bd['blocked_link'], $chk_bd['core_link'], '相互リンクの核心シグナル' ),
											array( '外注・パートナーフィルター', $list['block_partner'], $chk_bd['blocked_partner'], $chk_bd['core_partner'], '外注・パートナーの核心シグナル' ),
											array( '営業メールフィルター', $list['block_sales'], $chk_bd['blocked_sales'], $chk_bd['core_sales'], '営業メールの核心シグナル' ),
										);
										foreach ( $chk_filters as $chk_f ) :
											list( $f_label, $f_enabled, $f_blocked, $f_core, $f_core_label ) = $chk_f;
										?>
											<div style="margin-bottom:0.3em;">
												<?php echo esc_html( $f_label ); ?>:
												<?php
												if ( $f_blocked ) {
													echo '<strong style="color:#d63638;">ブロック</strong>（' . esc_html( $f_core_label ) . 'あり かつ 3点以上）';
												} elseif ( ! $f_core ) {
													echo '<strong style="color:#00a32a;">通過</strong>（' . esc_html( $f_core_label ) . 'が無いため、点数に関わらずブロックしません）';
												} else {
													echo '<strong style="color:#00a32a;">通過</strong>（' . esc_html( $f_core_label ) . 'はあるが合計3点未満）';
												}
												if ( ! $f_enabled ) {
													echo ' <span class="description">※ フィルター無効のため実際の送信では適用されません</span>';
												}
												?>
											</div>
										<?php endforeach; ?>
									</th>
								</tr>
							</tfoot>
						</table>
					<?php endif; ?>

				<?php endif; ?>
			<?php endif; ?>

			<?php if ( 'rules' === $tab ) : ?>
				<p>
					プラグインに組み込まれている判定ルールの仕組みです（<strong>閲覧のみ</strong>・内容の変更はできません）。<br>
					各ルールのON/OFFは「ブロック設定」タブで切り替え、実際の本文での動作は「判定チェッカー」タブで確認できます。
				</p>

				<h2 style="margin-bottom:0.4em;">判定の流れ</h2>
				<ol style="max-width:900px; margin-top:0;">
					<li>フォームの各入力欄（メール・テキスト・本文・URL・電話）を順に照合します。</li>
					<li>メールアドレス欄: 拒否メールアドレス（完全一致）→ 拒否ドメイン（サブドメイン含む）→ UUID管理番号・拒否パターン</li>
					<li>本文・テキスト欄: 拒否ドメイン → 拒否メールアドレス → 拒否文字列 → 相互リンクフィルター → 外注・パートナーフィルター → 営業メールフィルター → UUID管理番号 → 拒否パターン</li>
					<li>1つでも一致したらその場で送信をブロックし、最初に一致したルールを理由としてブロックログに記録します。</li>
				</ol>

				<h2 style="margin-bottom:0.4em;">内蔵ルール1: UUID形式の管理番号（現在: <?php echo $list['block_uuid'] ? '有効' : '<span style="color:#8c8f94;">無効</span>'; ?>）</h2>
				<p style="max-width:900px; margin-top:0;">
					「管理番号: 08ffb4e6-9d35-4f9e-b173-…」のような <code>8桁-4桁-4桁-4桁-12桁</code> の英数字ID（UUID）が含まれる送信をブロックします。
					迷惑メール業者が配信管理に使うIDで、正当な問い合わせに現れることはまずありません。
				</p>
				<p class="description">判定パターン（正規表現）: <code><?php echo esc_html( CF7SB_Blocklist::UUID_PATTERN ); ?></code></p>

				<h2 style="margin:1.4em 0 0.4em;">内蔵ルール2: 相互リンクフィルター（現在: <?php echo $list['block_link'] ? '有効' : '<span style="color:#8c8f94;">無効</span>'; ?>）／ 外注・パートナーフィルター（現在: <?php echo $list['block_partner'] ? '有効' : '<span style="color:#8c8f94;">無効</span>'; ?>）／ 営業メールフィルター（現在: <?php echo $list['block_sales'] ? '有効' : '<span style="color:#8c8f94;">無効</span>'; ?>）</h2>
				<p style="max-width:900px; margin-top:0;">
					3つのフィルターは下表のシグナルを共有し、<strong>2段構え</strong>で判定します。誤ブロックを防ぐための設計です。
				</p>
				<ol style="max-width:900px; margin-top:0;">
					<li><strong>核心シグナル（+2点）が無ければ、他が何点そろってもブロックしません。</strong><br>
						各フィルターに対応する核心シグナルが1つ以上一致することが必須条件です。</li>
					<li>核心シグナルがある場合のみ、他の核心シグナルや共通の加点条件（各+1点）を合算し、<strong>合計3点以上</strong>でブロックします。</li>
				</ol>
				<table class="widefat striped" style="max-width:1100px;">
					<thead>
						<tr>
							<th style="width:210px;">種別</th>
							<th style="width:70px; text-align:center;">加点</th>
							<th style="width:34%;">シグナル</th>
							<th>判定パターン（正規表現）</th>
						</tr>
					</thead>
					<tbody>
						<?php
						$genre_labels = array(
							'link'    => '<strong>相互リンクフィルターの核心</strong>',
							'sales'   => '<strong>営業メールフィルターの核心</strong>',
							'partner' => '<strong>外注・パートナーフィルターの核心</strong>',
							'weak'    => '共通の加点条件',
						);
						foreach ( CF7SB_Validator::filter_signals() as $rule_signal ) :
							list( $sig_genre, $sig_label, $sig_points, $sig_pattern ) = $rule_signal;
						?>
							<tr>
								<td><?php echo isset( $genre_labels[ $sig_genre ] ) ? wp_kses_post( $genre_labels[ $sig_genre ] ) : esc_html( $sig_genre ); ?></td>
								<td style="text-align:center;">+<?php echo (int) $sig_points; ?></td>
								<td><?php echo esc_html( $sig_label ); ?></td>
								<td style="word-break:break-all;">
									<?php echo ( 'url3' === $sig_pattern ) ? '（正規表現ではなくURLの個数で判定: 3か所以上）' : '<code>' . esc_html( $sig_pattern ) . '</code>'; ?>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
				<p class="description" style="margin-top:0.8em;">
					この表はプラグイン本体の判定コードから自動生成しているため、表示と実際の動作が食い違うことはありません。プラグインの更新でシグナルが追加・調整されると、この表にも自動で反映されます。
				</p>
			<?php endif; ?>

			<?php
			if ( 'log' === $tab ) :
				$log_per   = 100;
				$log_page  = isset( $_GET['log_page'] ) ? max( 1, (int) $_GET['log_page'] ) : 1;
				$log_data  = CF7SB_Blocklist::fetch_logs( $log_per, ( $log_page - 1 ) * $log_per );
				$log_total = (int) $log_data['total'];
				$log_pages = max( 1, (int) ceil( $log_total / $log_per ) );
				$log_from  = $log_total ? min( $log_total, ( $log_page - 1 ) * $log_per + 1 ) : 0;
				$log_to    = min( $log_total, ( $log_page - 1 ) * $log_per + count( $log_data['logs'] ) );
				$log_base  = add_query_arg( 'tab', 'log', $base_url );

				// ページ送りのナビ（表の上下に同じものを出す）
				ob_start();
				if ( $log_pages > 1 ) :
				?>
					<div style="display:flex; align-items:center; gap:10px; margin:0.6em 0;">
						<a class="button <?php echo $log_page <= 1 ? 'disabled' : ''; ?>"
							href="<?php echo esc_url( add_query_arg( 'log_page', max( 1, $log_page - 1 ), $log_base ) ); ?>"
							<?php echo $log_page <= 1 ? 'aria-disabled="true" onclick="return false;"' : ''; ?>>&lsaquo; 前の<?php echo (int) $log_per; ?>件</a>
						<span><?php echo (int) $log_page; ?> / <?php echo (int) $log_pages; ?> ページ（全 <?php echo (int) $log_total; ?> 件）</span>
						<a class="button <?php echo $log_page >= $log_pages ? 'disabled' : ''; ?>"
							href="<?php echo esc_url( add_query_arg( 'log_page', min( $log_pages, $log_page + 1 ), $log_base ) ); ?>"
							<?php echo $log_page >= $log_pages ? 'aria-disabled="true" onclick="return false;"' : ''; ?>>次の<?php echo (int) $log_per; ?>件 &rsaquo;</a>
						<?php if ( $log_pages > 2 ) : ?>
							<a href="<?php echo esc_url( add_query_arg( 'log_page', 1, $log_base ) ); ?>">最初へ</a>
							<a href="<?php echo esc_url( add_query_arg( 'log_page', $log_pages, $log_base ) ); ?>">最後へ</a>
						<?php endif; ?>
					</div>
				<?php
				endif;
				$log_nav = ob_get_clean();
			?>
				<p>
					中央サーバーに記録された、ブロックした送信の履歴です（プラグインを導入した<strong>全サイト共通</strong>・件数の上限なく全件保持）。
				</p>

				<?php if ( ! empty( $log_data['error'] ) ) : ?>
					<div class="notice notice-error inline"><p>ログを取得できませんでした。（<?php echo esc_html( $log_data['error'] ); ?>）</p></div>
				<?php endif; ?>

				<?php if ( ! empty( $log_data['counts'] ) ) : ?>
					<h2 style="margin-bottom:0.4em;">理由別の内訳（記録済み <?php echo (int) $log_data['total']; ?> 件）</h2>
					<table class="widefat striped" style="max-width:520px; margin-bottom:1.5em;">
						<thead><tr><th>ブロック理由</th><th style="width:90px; text-align:right;">件数</th></tr></thead>
						<tbody>
							<?php foreach ( $log_data['counts'] as $rule => $count ) : ?>
								<tr>
									<td><?php echo esc_html( CF7SB_Blocklist::rule_label( $rule ) ); ?></td>
									<td style="text-align:right;"><?php echo (int) $count; ?></td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				<?php endif; ?>

				<h2 style="margin-bottom:0.4em;">履歴<?php echo $log_total ? '（全 ' . (int) $log_total . ' 件中 ' . (int) $log_from . '〜' . (int) $log_to . ' 件目を表示）' : ''; ?></h2>
				<?php echo $log_nav; // 中身はこのファイル内で組み立てた管理画面のHTMLのみ ?>
				<table class="widefat striped">
					<thead>
						<tr>
							<th style="width:140px;">日時</th>
							<th style="width:34%;">サイト名</th>
							<th style="white-space:nowrap;">ブロック理由</th>
							<th style="width:150px;">該当値</th>
							<th style="width:170px;">メールアドレス</th>
							<th>内容（抜粋）</th>
						</tr>
					</thead>
					<tbody>
						<?php if ( empty( $log_data['logs'] ) ) : ?>
							<tr><td colspan="6">まだブロックの記録はありません。</td></tr>
						<?php else : ?>
							<?php foreach ( $log_data['logs'] as $row ) : ?>
								<tr>
									<td><?php echo esc_html( wp_date( 'Y-m-d H:i', (int) $row['time'] ) ); ?></td>
									<td><?php echo esc_html( $row['site'] ); ?></td>
									<td style="white-space:nowrap;"><?php echo esc_html( CF7SB_Blocklist::rule_label( $row['rule'] ) ); ?></td>
									<td style="word-break:break-all;"><code><?php echo esc_html( $row['matched'] ); ?></code></td>
									<td style="word-break:break-all;"><?php echo esc_html( $row['email'] ); ?></td>
									<td style="word-break:break-all;">
										<?php if ( mb_strlen( $row['excerpt'] ) > 120 ) : ?>
											<span class="cf7sb-log-short"><?php echo esc_html( mb_substr( $row['excerpt'], 0, 120 ) ); ?>…</span>
											<span class="cf7sb-log-full" hidden style="white-space:pre-wrap;"><?php echo esc_html( $row['excerpt'] ); ?></span>
											<button type="button" class="button button-small cf7sb-log-toggle" style="display:block; margin-top:4px;">全文を表示</button>
										<?php else : ?>
											<?php echo esc_html( $row['excerpt'] ); ?>
										<?php endif; ?>
										<span class="description" style="display:block;">
											項目: <?php echo esc_html( $row['field'] ); ?>
											<?php if ( ! empty( $row['form'] ) ) : ?> ／ フォーム: <?php echo esc_html( $row['form'] ); ?><?php endif; ?>
											<?php if ( ! empty( $row['ip'] ) ) : ?> ／ IP: <?php echo esc_html( $row['ip'] ); ?><?php endif; ?>
										</span>
									</td>
								</tr>
							<?php endforeach; ?>
						<?php endif; ?>
					</tbody>
				</table>

				<?php echo $log_nav; // 中身はこのファイル内で組み立てた管理画面のHTMLのみ ?>

				<?php if ( ! empty( $log_data['logs'] ) ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:1em;">
						<?php wp_nonce_field( 'cf7sb_clear_logs' ); ?>
						<input type="hidden" name="action" value="cf7sb_clear_logs">
						<button type="submit" class="button button-link-delete" onclick="return confirm('ブロックログをすべて消去しますか？（全サイト共通のログです）');">ログをすべて消去する</button>
					</form>
				<?php endif; ?>

				<?php if ( $is_server ) : ?>
					<?php
					$sheet_url     = CF7SB_Server::get_sheet_url();
					$sheet_link    = CF7SB_Server::get_sheet_link();
					$sheet_pending = get_transient( 'cf7sb_sheet_pending_' . get_current_user_id() );
					if ( false !== $sheet_pending ) {
						delete_transient( 'cf7sb_sheet_pending_' . get_current_user_id() );
					}
					?>
					<hr style="margin:2em 0 1.4em;">
					<h2 style="margin-bottom:0.4em;">Googleスプレッドシートへの記録</h2>
					<p class="description" style="max-width:800px; margin-top:0;">
						ブロックのたびに、あなたのGoogleドライブのスプレッドシートへ1行ずつ自動で追記します（全サイト共通・無料）。ログを消去してもシート側の記録は残ります。
					</p>

					<?php if ( '' !== $sheet_url ) : ?>
						<p style="margin:1em 0 0.6em;">
							<span style="color:#00a32a; font-weight:600; margin-right:0.8em;"><span class="dashicons dashicons-yes-alt" style="vertical-align:text-bottom;"></span> 連携中</span>
							<?php if ( '' !== $sheet_link ) : ?>
								<a class="button button-primary" href="<?php echo esc_url( $sheet_link ); ?>" target="_blank" rel="noopener">スプレッドシートを開く</a>
							<?php endif; ?>
						</p>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block; margin:0 0.6em 0 0;">
							<?php wp_nonce_field( 'cf7sb_sheet_test' ); ?>
							<input type="hidden" name="action" value="cf7sb_sheet_test">
							<button type="submit" class="button">テスト送信（1行追記）</button>
						</form>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block; margin:0;">
							<?php wp_nonce_field( 'cf7sb_save_sheet' ); ?>
							<input type="hidden" name="action" value="cf7sb_save_sheet">
							<input type="hidden" name="cf7sb_sheet_url" value="">
							<button type="submit" class="button button-link-delete" onclick="return confirm('スプレッドシートとの連携を解除しますか？（シートに記録済みの行はそのまま残ります）');">連携を解除</button>
						</form>
					<?php else : ?>
						<ol style="max-width:820px; margin:1em 0 0 1.6em; line-height:1.9;">
							<li style="margin-bottom:0.9em;">
								<button type="button" class="button" id="cf7sb_gas_copy">コードをコピー</button>
								→ <a class="button" href="https://script.google.com/create" target="_blank" rel="noopener">Apps Script を開く</a>
								→ 最初から入っているコードを消して貼り付け、保存（⌘+S／Ctrl+S）
							</li>
							<li style="margin-bottom:0.9em;">
								右上の「<strong>デプロイ → 新しいデプロイ</strong>」→ 種類「<strong>ウェブアプリ</strong>」、アクセスできるユーザー「<strong>全員</strong>」にして「デプロイ」<br>
								<span class="description">初回だけGoogleの確認画面が出ます：「アクセスを承認」→ 自分のアカウント →「詳細」→「（プロジェクト名）に移動」→「許可」</span>
							</li>
							<li>
								表示された「<strong>ウェブアプリのURL</strong>」を貼り付けて「連携する」
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin:0.4em 0 0.2em;">
									<?php wp_nonce_field( 'cf7sb_save_sheet' ); ?>
									<input type="hidden" name="action" value="cf7sb_save_sheet">
									<input type="url" name="cf7sb_sheet_url" class="large-text code" style="max-width:560px;" required
										value="<?php echo esc_attr( false !== $sheet_pending ? $sheet_pending : '' ); ?>"
										placeholder="https://script.google.com/macros/s/…/exec">
									<button type="submit" class="button button-primary" style="vertical-align:baseline;">連携する</button>
								</form>
								<span class="description">記録用のスプレッドシート（CF7 Spam Blocker ブロックログ）が自動で作られ、テスト行が1行入れば完了です。URLは他人に教えないでください。</span>
							</li>
						</ol>
						<details style="max-width:820px; margin:1em 0 0;">
							<summary style="cursor:pointer; color:#2271b1;">貼り付けるコードを見る</summary>
							<textarea readonly id="cf7sb_gas_code" class="large-text code" rows="14" style="margin-top:0.6em;" onclick="this.select();"><?php echo esc_textarea( self::gas_code() ); ?></textarea>
						</details>
					<?php endif; ?>
				<?php endif; ?>
			<?php endif; ?>

			<?php
			if ( 'sites' === $tab ) :
				$site_data = CF7SB_Blocklist::fetch_sites();
				$latest_ver = '';
				foreach ( $site_data['sites'] as $s ) {
					if ( '' === $latest_ver || version_compare( $s['version'], $latest_ver, '>' ) ) {
						$latest_ver = $s['version'];
					}
				}
			?>
				<p>
					このブロックリストを共有しているサイトの一覧です（<?php echo count( $site_data['sites'] ); ?> サイト）。
					各サイトがリストを取得したときに自動で記録されます（通常1時間ごと）。
				</p>

				<?php if ( ! empty( $site_data['error'] ) ) : ?>
					<div class="notice notice-error inline"><p>サイト一覧を取得できませんでした。（<?php echo esc_html( $site_data['error'] ); ?>）</p></div>
				<?php endif; ?>

				<table class="widefat striped">
					<thead>
						<tr>
							<th style="width:34%;">サイト名</th>
							<th style="width:26%;">URL</th>
							<th style="width:110px;">役割</th>
							<th style="width:120px;">バージョン</th>
							<th style="width:150px;">最終確認</th>
							<th style="width:90px;"></th>
						</tr>
					</thead>
					<tbody>
						<?php if ( empty( $site_data['sites'] ) ) : ?>
							<tr><td colspan="6">まだ記録がありません。各サイトの「ブロック設定」タブを開くか、1時間ほど待つと表示されます。</td></tr>
						<?php else : ?>
							<?php foreach ( $site_data['sites'] as $site ) : ?>
								<tr>
									<td><strong><?php echo esc_html( $site['name'] ); ?></strong></td>
									<td style="word-break:break-all;"><a href="<?php echo esc_url( $site['url'] ); ?>" target="_blank" rel="noopener"><?php echo esc_html( $site['url'] ); ?></a></td>
									<td>
										<?php if ( 'central' === $site['role'] ) : ?>
											<span class="dashicons dashicons-shield" style="color:#00a32a; vertical-align:text-bottom;"></span> 中央サーバー
										<?php else : ?>
											接続サイト
										<?php endif; ?>
									</td>
									<td>
										<?php echo esc_html( $site['version'] ); ?>
										<?php if ( $latest_ver && version_compare( $site['version'], $latest_ver, '<' ) ) : ?>
											<span style="color:#b32d2e;">（要更新）</span>
										<?php endif; ?>
									</td>
									<td><?php echo esc_html( wp_date( 'Y-m-d H:i', (int) $site['last_seen'] ) ); ?></td>
									<td>
										<?php if ( 'central' !== $site['role'] ) : ?>
											<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin:0;">
												<?php wp_nonce_field( 'cf7sb_remove_site' ); ?>
												<input type="hidden" name="action" value="cf7sb_remove_site">
												<input type="hidden" name="site_id" value="<?php echo esc_attr( $site['id'] ); ?>">
												<button type="submit" class="button-link button-link-delete" onclick="return confirm('この記録を削除しますか？（相手サイトの設定は変わりません）');">記録を削除</button>
											</form>
										<?php endif; ?>
									</td>
								</tr>
							<?php endforeach; ?>
						<?php endif; ?>
					</tbody>
				</table>
				<p class="description" style="margin-top:0.8em;">
					「記録を削除」は一覧からこのサイトの記録を消すだけです（運用をやめたサイトの整理用）。そのサイトでプラグインが動いていれば、次回の取得時に再び表示されます。
				</p>
			<?php endif; ?>
		</div>
		<style>
		.cf7sb-tags{display:flex;flex-wrap:wrap;gap:6px;align-items:center;max-width:640px;min-height:38px;
			padding:8px;border:1px solid #8c8f94;border-radius:4px;background:#fff;box-sizing:border-box;}
		.cf7sb-tag{display:inline-flex;align-items:center;gap:5px;background:#f0f0f1;border:1px solid #c3c4c7;
			border-radius:3px;padding:3px 8px;font-size:13px;font-family:Consolas,Monaco,monospace;word-break:break-all;}
		.cf7sb-tag-x{border:0;background:none;color:#787c82;cursor:pointer;padding:0 2px;font-size:16px;line-height:1;}
		.cf7sb-tag-x:hover{color:#d63638;}
		.cf7sb-tags-empty{color:#787c82;font-size:13px;}
		.cf7sb-tag-add{flex-shrink:0;}
		.cf7sb-modal-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:100100;}
		.cf7sb-modal-overlay.open{display:flex;align-items:flex-start;justify-content:center;padding-top:12vh;}
		.cf7sb-modal{background:#fff;border-radius:4px;box-shadow:0 3px 30px rgba(0,0,0,.3);
			padding:1.2em 1.5em 1.4em;width:540px;max-width:90vw;box-sizing:border-box;}
		.cf7sb-modal-title{margin:0 0 .3em;font-size:1.15em;}
		.cf7sb-modal-buttons{margin-top:.9em;text-align:right;}
		.cf7sb-modal-buttons .button{margin-left:6px;}
		</style>
		<script>
		( function () {
			function copyValue( input, button ) {
				input.focus();
				input.select();
				var done = function () {
					var label = button.textContent;
					button.textContent = 'コピーしました ✓';
					setTimeout( function () { button.textContent = label; }, 1500 );
				};
				// 書き込めないとき（権限・非https など）は、欄を見える状態にして選択し、従来の方法でコピーする
				var fallback = function () {
					var box = input.closest( 'details' );
					if ( box ) {
						box.open = true;
					}
					input.focus();
					input.select();
					if ( document.execCommand( 'copy' ) ) {
						done();
					}
				};
				if ( navigator.clipboard && navigator.clipboard.writeText ) {
					navigator.clipboard.writeText( input.value ).then( done, fallback );
				} else {
					fallback();
				}
			}

			var key = document.getElementById( 'cf7sb_key' );
			var toggle = document.getElementById( 'cf7sb_key_toggle' );
			if ( key && toggle ) {
				toggle.addEventListener( 'click', function () {
					var hidden = ( 'password' === key.type );
					key.type = hidden ? 'text' : 'password';
					toggle.textContent = hidden ? '隠す' : '表示';
				} );
			}
			var keyCopy = document.getElementById( 'cf7sb_key_copy' );
			if ( key && keyCopy ) {
				keyCopy.addEventListener( 'click', function () { copyValue( key, keyCopy ); } );
			}
			var codeOut = document.getElementById( 'cf7sb_setup_code_out' );
			var codeCopy = document.getElementById( 'cf7sb_code_copy' );
			if ( codeOut && codeCopy ) {
				codeCopy.addEventListener( 'click', function () { copyValue( codeOut, codeCopy ); } );
			}
			var gasCode = document.getElementById( 'cf7sb_gas_code' );
			var gasCopy = document.getElementById( 'cf7sb_gas_copy' );
			if ( gasCode && gasCopy ) {
				gasCopy.addEventListener( 'click', function () { copyValue( gasCode, gasCopy ); } );
			}

			// ブロックログ: 抜粋と全文をボタンで切り替える
			document.querySelectorAll( '.cf7sb-log-toggle' ).forEach( function ( btn ) {
				btn.addEventListener( 'click', function () {
					var cell    = btn.closest( 'td' );
					var shortEl = cell.querySelector( '.cf7sb-log-short' );
					var fullEl  = cell.querySelector( '.cf7sb-log-full' );
					var opening = fullEl.hasAttribute( 'hidden' );
					fullEl.toggleAttribute( 'hidden', ! opening );
					shortEl.toggleAttribute( 'hidden', opening );
					btn.textContent = opening ? '折りたたむ' : '全文を表示';
				} );
			} );

			// タグ入力UI: textareaを隠し、登録済み項目をタグで表示。追加はモーダル、削除は×ボタン。
			// 値の実体は元のtextareaに持たせたままなので、保存処理・入力復元はそのまま動く。
			var modalOverlay = null, modalTitle = null, modalInput = null, modalOnAdd = null;

			function splitLines( text ) {
				return text.split( /\r\n|\r|\n/ )
					.map( function ( s ) { return s.trim(); } )
					.filter( function ( s ) { return '' !== s; } );
			}

			function ensureModal() {
				if ( modalOverlay ) {
					return;
				}
				modalOverlay = document.createElement( 'div' );
				modalOverlay.className = 'cf7sb-modal-overlay';
				modalOverlay.innerHTML =
					'<div class="cf7sb-modal" role="dialog" aria-modal="true">' +
					'<h2 class="cf7sb-modal-title"></h2>' +
					'<p class="description">1行に1件ずつ入力してください（複数行まとめて貼り付けも可）。</p>' +
					'<textarea rows="5" class="large-text code cf7sb-modal-input"></textarea>' +
					'<div class="cf7sb-modal-buttons">' +
					'<button type="button" class="button cf7sb-modal-cancel">キャンセル</button>' +
					'<button type="button" class="button button-primary cf7sb-modal-add">追加する</button>' +
					'</div></div>';
				document.body.appendChild( modalOverlay );
				modalTitle = modalOverlay.querySelector( '.cf7sb-modal-title' );
				modalInput = modalOverlay.querySelector( '.cf7sb-modal-input' );

				var close = function () { modalOverlay.classList.remove( 'open' ); };
				modalOverlay.querySelector( '.cf7sb-modal-cancel' ).addEventListener( 'click', close );
				modalOverlay.addEventListener( 'click', function ( e ) {
					if ( e.target === modalOverlay ) { close(); }
				} );
				document.addEventListener( 'keydown', function ( e ) {
					if ( 'Escape' === e.key && modalOverlay.classList.contains( 'open' ) ) { close(); }
				} );
				modalOverlay.querySelector( '.cf7sb-modal-add' ).addEventListener( 'click', function () {
					var lines = splitLines( modalInput.value );
					if ( lines.length && modalOnAdd ) {
						modalOnAdd( lines );
					}
					close();
				} );
			}

			function openModal( label, onAdd ) {
				ensureModal();
				modalOnAdd = onAdd;
				modalTitle.textContent = label + ' を追加';
				modalInput.value = '';
				modalOverlay.classList.add( 'open' );
				modalInput.focus();
			}

			function initTagList( source ) {
				var editable = ! source.disabled;
				var label = source.getAttribute( 'data-cf7sb-label' ) || '';
				var wrap = document.createElement( 'div' );
				wrap.className = 'cf7sb-tags';
				source.parentNode.insertBefore( wrap, source );
				source.style.display = 'none';

				var values = function () { return splitLines( source.value ); };
				var sync = function ( list ) {
					source.value = list.join( '\n' );
					// 変更検知（保存ボタンの活性化）を通常入力と同じ経路で発火させる
					source.dispatchEvent( new Event( 'input', { bubbles: true } ) );
					rebuild();
				};
				var rebuild = function () {
					wrap.innerHTML = '';
					var list = values();
					list.forEach( function ( value, index ) {
						var tag = document.createElement( 'span' );
						tag.className = 'cf7sb-tag';
						var text = document.createElement( 'span' );
						text.textContent = value;
						tag.appendChild( text );
						if ( editable ) {
							var del = document.createElement( 'button' );
							del.type = 'button';
							del.className = 'cf7sb-tag-x';
							del.setAttribute( 'aria-label', '「' + value + '」を削除' );
							del.textContent = '×';
							del.addEventListener( 'click', function () {
								var current = values();
								current.splice( index, 1 );
								sync( current );
							} );
							tag.appendChild( del );
						}
						wrap.appendChild( tag );
					} );
					if ( ! list.length ) {
						var empty = document.createElement( 'span' );
						empty.className = 'cf7sb-tags-empty';
						empty.textContent = '登録なし';
						wrap.appendChild( empty );
					}
					if ( editable ) {
						var add = document.createElement( 'button' );
						add.type = 'button';
						add.className = 'button cf7sb-tag-add';
						add.textContent = '＋ 追加する';
						add.addEventListener( 'click', function () {
							openModal( label, function ( lines ) {
								var current = values();
								lines.forEach( function ( value ) {
									if ( -1 === current.indexOf( value ) ) {
										current.push( value );
									}
								} );
								sync( current );
							} );
						} );
						wrap.appendChild( add );
					}
				};
				rebuild();
			}

			document.querySelectorAll( 'textarea.cf7sb-taglist' ).forEach( initTagList );

			// ブロック設定: 変更がない間は保存ボタンを押せなくする
			var blForm = document.getElementById( 'cf7sb_blocklist_form' );
			if ( blForm ) {
				var saveBtn = blForm.querySelector( 'input[type="submit"], button[type="submit"]' );
				if ( saveBtn ) {
					var snapshot = function () {
						var parts = [];
						blForm.querySelectorAll( 'input, textarea' ).forEach( function ( el ) {
							if ( 'hidden' === el.type || 'submit' === el.type ) {
								return;
							}
							parts.push( el.name + '=' + ( 'checkbox' === el.type ? el.checked : el.value ) );
						} );
						return parts.join( '\n' );
					};
					var baseline = snapshot();
					var pending  = '1' === blForm.getAttribute( 'data-pending' ); // 未保存の復元入力があるときは最初から押せる
					var update = function () {
						saveBtn.disabled = ! pending && snapshot() === baseline;
					};
					blForm.addEventListener( 'input', update );
					blForm.addEventListener( 'change', update );
					update();
				}
			}
		} )();
		</script>
		<?php
	}
}
