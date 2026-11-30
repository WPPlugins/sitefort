<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\FileIntegrity;

if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Bounded image type verifier used by deep scans.
 */
class ImageTypeVerifier {

	private const HEADER_BYTES = 16384;
	private const SVG_BYTES    = 65536;

	private const SUPPORTED_EXTENSIONS = [ 'jpg', 'jpeg', 'png', 'gif', 'ico', 'svg', 'webp' ];

	// Elements that run or load other content in a browser.
	private const SVG_ACTIVE_ELEMENTS = [ 'script', 'iframe', 'embed', 'object', 'form', 'meta' ];

	// A prefixed element only runs when its prefix is bound to one of these.
	private const SVG_ACTIVE_NAMESPACES = [ 'http://www.w3.org/2000/svg', 'http://www.w3.org/1999/xhtml' ];

	// Event handler attributes browsers run on HTML and SVG elements. Other on* names are inert.
	private const SVG_EVENT_ATTRIBUTES = [
		'onabort', 'onactivate', 'onafterprint', 'onafterscriptexecute', 'onanimationcancel', 'onanimationend',
		'onanimationiteration', 'onanimationstart', 'onauxclick', 'onbeforecopy', 'onbeforecut', 'onbeforeinput',
		'onbeforematch', 'onbeforepaste', 'onbeforeprint', 'onbeforescriptexecute', 'onbeforetoggle', 'onbeforeunload',
		'onbeforexrselect', 'onbegin', 'onblur', 'oncancel', 'oncanplay', 'oncanplaythrough', 'onchange', 'onclick',
		'onclose', 'oncommand', 'oncontentvisibilityautostatechange', 'oncontextlost', 'oncontextmenu',
		'oncontextrestored', 'oncopy', 'oncuechange', 'oncut', 'ondblclick', 'ondrag', 'ondragend', 'ondragenter',
		'ondragexit', 'ondragleave', 'ondragover', 'ondragstart', 'ondrop', 'ondurationchange', 'onemptied', 'onend',
		'onended', 'onerror', 'onfocus', 'onfocusin', 'onfocusout', 'onformdata', 'onfullscreenchange',
		'onfullscreenerror', 'ongotpointercapture', 'onhashchange', 'oninput', 'oninvalid', 'onkeydown', 'onkeypress',
		'onkeyup', 'onlanguagechange', 'onload', 'onloadeddata', 'onloadedmetadata', 'onloadend', 'onloadstart',
		'onlostpointercapture', 'onmessage', 'onmessageerror', 'onmousedown', 'onmouseenter', 'onmouseleave',
		'onmousemove', 'onmouseout', 'onmouseover', 'onmouseup', 'onmousewheel', 'onmozfullscreenchange',
		'onmozfullscreenerror', 'onoffline', 'ononline', 'onpagehide', 'onpagereveal', 'onpageshow', 'onpageswap',
		'onpaste', 'onpause', 'onplay', 'onplaying', 'onpointercancel', 'onpointerdown', 'onpointerenter',
		'onpointerleave', 'onpointermove', 'onpointerout', 'onpointerover', 'onpointerrawupdate', 'onpointerup',
		'onpopstate', 'onprogress', 'onratechange', 'onrejectionhandled', 'onrepeat', 'onreset', 'onresize', 'onscroll',
		'onscrollend', 'onscrollsnapchange', 'onscrollsnapchanging', 'onsearch', 'onsecuritypolicyviolation',
		'onseeked', 'onseeking', 'onselect', 'onselectionchange', 'onselectstart', 'onshow', 'onslotchange',
		'onstalled', 'onstorage', 'onsubmit', 'onsuspend', 'ontimeupdate', 'ontoggle', 'ontouchcancel', 'ontouchend',
		'ontouchmove', 'ontouchstart', 'ontransitioncancel', 'ontransitionend', 'ontransitionrun', 'ontransitionstart',
		'onunhandledrejection', 'onunload', 'onvolumechange', 'onwaiting', 'onwebkitanimationend',
		'onwebkitanimationiteration', 'onwebkitanimationstart', 'onwebkitfullscreenchange', 'onwebkitfullscreenerror',
		'onwebkitmouseforcechanged', 'onwebkitmouseforcedown', 'onwebkitmouseforceup', 'onwebkitmouseforcewillbegin',
		'onwebkitplaybacktargetavailabilitychanged', 'onwebkittransitionend', 'onwebkitwillrevealbottom', 'onwheel',
		'onzoom',
	];

	// Attributes a browser follows as a URL. SMIL 'values' holds a list.
	private const SVG_URL_ATTRIBUTES = [ 'href', 'src', 'to', 'from', 'by', 'values' ];

	// Length of 'data:text/html', the longest scheme checked.
	private const SVG_SCHEME_BYTES = 14;

	// Caps entity values and the references expanded per pass; real files stay far below both.
	private const SVG_ENTITY_LIMIT = 1024;

	// Real files stay far below this once carried values are compacted.
	private const SVG_CARRY_BYTES = 1048576;

	private const SVG_SPACE = " \t\n\r\f";

	/**
	 * @param string $extension Lowercase file extension without dot.
	 * @return bool
	 */
	public static function is_supported_extension( string $extension ): bool {
		return in_array( self::normalize_extension( $extension ), self::SUPPORTED_EXTENSIONS, true );
	}

	/**
	 * Decide whether a failed image payload check is security-relevant enough
	 * to surface as a fake-image finding.
	 *
	 * Only content that can run qualifies: PHP in any image, active markup in an
	 * SVG. Servers send other files as images, so they stay in the cloud path.
	 *
	 * @param array<string,mixed> $result Verifier result.
	 * @return bool
	 */
	public static function is_security_finding( array $result ): bool {
		if ( ! empty( $result['valid'] ) ) {
			return false;
		}

		$reason = (string) ( $result['reason'] ?? '' );
		if ( in_array( $reason, [ 'embedded_code_payload', 'svg_active_content' ], true ) ) {
			return true;
		}

		return 'non_image_payload' === $reason && 'php' === ( $result['detected_type'] ?? '' );
	}

	/**
	 * Verify that a file with an image extension is actually an image payload.
	 *
	 * @param string $file_path Absolute path.
	 * @param string $extension Extension without dot.
	 * @return array<string,mixed>
	 */
	public static function verify( string $file_path, string $extension ): array {
		$extension = self::normalize_extension( $extension );
		$result    = self::base_result( $extension );

		if ( ! in_array( $extension, self::SUPPORTED_EXTENSIONS, true ) ) {
			$result['reason'] = 'unsupported_image_extension';
			return $result;
		}

		if ( ! is_file( $file_path ) || ! is_readable( $file_path ) ) {
			$result['reason'] = 'unreadable_image';
			return $result;
		}

		$size = @filesize( $file_path );
		if ( $size === false || (int) $size <= 0 ) {
			$result['reason'] = 'empty_image';
			return $result;
		}
		$result['file_size'] = (int) $size;

		if ( 'svg' === $extension ) {
			return self::verify_svg( $file_path, $result );
		}

		$header = @file_get_contents( $file_path, false, null, 0, min( self::HEADER_BYTES, (int) $size ) );
		if ( ! is_string( $header ) || '' === $header ) {
			$result['reason'] = 'header_read_failed';
			return $result;
		}
		$result['bytes_checked'] = strlen( $header );

		$magic_type = self::detect_magic_type( $header );
		$result['detected_type'] = $magic_type;
		if ( ! self::is_supported_image_type( $magic_type ) ) {
			$result['reason'] = '' === $magic_type ? 'missing_image_magic' : 'non_image_payload';
			return $result;
		}

		$image_size = self::read_image_size( $file_path );
		if ( null !== $image_size ) {
			$parser_type = self::image_type_from_getimagesize( $image_size );
			if ( '' !== $parser_type ) {
				$result['parser_type'] = $parser_type;
			}
			if ( '' !== $parser_type && $parser_type !== $magic_type ) {
				$result['reason'] = 'image_parser_mismatch';
				return $result;
			}
		} elseif ( in_array( $magic_type, [ 'jpg', 'png', 'gif' ], true ) ) {
			$result['reason'] = 'image_parser_failed';
			return $result;
		}

		$result['valid']  = true;
		$result['reason'] = 'valid_image';
		return $result;
	}

	/**
	 * @param string $extension
	 * @return string
	 */
	private static function normalize_extension( string $extension ): string {
		$extension = strtolower( ltrim( trim( $extension ), '.' ) );
		return 'jpeg' === $extension ? 'jpg' : $extension;
	}

	/**
	 * @param string $extension
	 * @return array<string,mixed>
	 */
	private static function base_result( string $extension ): array {
		return [
			'valid'              => false,
			'reason'             => 'unknown',
			'expected_extension' => $extension,
			'expected_mime'      => self::expected_mimes( $extension ),
			'detected_type'      => '',
			'parser_type'        => '',
			'bytes_checked'      => 0,
			'file_size'          => 0,
		];
	}

	/**
	 * @param string $file_path
	 * @param array<string,mixed> $result
	 * @return array<string,mixed>
	 */
	private static function verify_svg( string $file_path, array $result ): array {
		$size    = (int) ( $result['file_size'] ?? 0 );
		$content = @file_get_contents( $file_path, false, null, 0, min( self::SVG_BYTES, $size ) );
		if ( ! is_string( $content ) || '' === $content ) {
			$result['reason'] = 'header_read_failed';
			return $result;
		}

		$result['bytes_checked'] = strlen( $content );

		$active = self::svg_active_content( $file_path );
		if ( 'php' === $active ) {
			$result['reason']        = 'non_image_payload';
			$result['detected_type'] = 'php';
			return $result;
		}

		$has_root = (bool) preg_match( '/<(?:[\w.-]+:)?svg[\s\/>]/i', $content );
		$result['detected_type'] = $has_root ? 'svg' : self::detect_magic_type( $content );
		if ( 'markup' === $active ) {
			$result['reason'] = 'svg_active_content';
			return $result;
		}
		if ( ! $has_root && ! self::is_supported_image_type( $result['detected_type'] ) ) {
			$result['reason'] = 'missing_svg_root';
			return $result;
		}

		$result['valid']  = true;
		$result['reason'] = 'valid_image';
		return $result;
	}

	/**
	 * Find what in an SVG runs when it is opened or included: 'php', 'markup' or ''.
	 *
	 * Tags are read the way a browser reads them, so text, comments, CDATA and
	 * attribute contents such as base64 never match on their own.
	 */
	private static function svg_active_content( string $file_path ): string {
		// WP_Filesystem reads whole files; keep local SVG reads bounded.
		$offset = 0;
		$buffer = '';
		$state  = [ 'entities' => [], 'namespaces' => [], 'root' => false ];
		do {
			$chunk   = (string) @file_get_contents( $file_path, false, null, $offset, self::SVG_BYTES );
			$offset += strlen( $chunk );
			$done    = '' === $chunk;
			$buffer .= $chunk;
			[ $found, $resume ] = self::svg_markup_active( $buffer, $state, $done );
			$buffer = self::svg_compact( substr( $buffer, $resume ) );
			if ( '' === $found && strlen( $buffer ) > self::SVG_CARRY_BYTES ) {
				$found = 'markup';
			}
		} while ( '' === $found && ! $done );

		return $found;
	}

	/**
	 * Scan markup up to an unfinished construct at its end, unless $final.
	 *
	 * @param array{entities:array<string,string>,namespaces:array<string,bool>,root:bool} $state Carried between reads.
	 * @return array{0:string,1:int} Finding and the offset to resume from with more input.
	 */
	private static function svg_markup_active( string $markup, array &$state, bool $final ): array {
		// PHP runs from an included file whatever XML context surrounds it.
		if ( BinaryContentChecker::contains_php_payload( $markup ) ) {
			return [ 'php', 0 ];
		}

		$length = strlen( $markup );
		$pos    = 0;
		while ( false !== ( $open = strpos( $markup, '<', $pos ) ) ) {
			$unfinished = [ '', $final ? $length : $open ];
			if ( $open + 1 >= $length ) {
				return $unfinished;
			}
			if ( 0 === substr_compare( $markup, '<!--', $open, 4 ) ) {
				// Searching from the first dash also ends '<!-->' at once, as HTML does.
				$ends = array_filter( [ strpos( $markup, '-->', $open + 2 ), strpos( $markup, '--!>', $open + 2 ) ], 'is_int' );
				if ( ! $ends ) {
					return $unfinished;
				}
				$pos = (int) strpos( $markup, '>', min( $ends ) ) + 1;
				continue;
			}
			// CDATA inside the SVG is text. Before the root, HTML ends it at the first '>'.
			if ( $state['root'] && 0 === substr_compare( $markup, '<![CDATA[', $open, 9 ) ) {
				$close = strpos( $markup, ']]>', $open + 9 );
				if ( false === $close ) {
					return $unfinished;
				}
				$pos = $close + 3;
				continue;
			}
			if ( '!' === $markup[ $open + 1 ] && preg_match( '/\G<![A-Za-z]/', $markup, $match, 0, $open ) ) {
				// The DTD's internal subset is read on as markup, one declaration at a time.
				if ( preg_match( '/\G<!DOCTYPE\b(?:[^>\["\']++|"[^"]*+"|\'[^\']*+\')*+[\[>]/i', $markup, $match, 0, $open ) ) {
					$pos = $open + strlen( $match[0] );
					continue;
				}
				if ( ! preg_match( '/\G<!(?:[^>"\']++|"[^"]*+"|\'[^\']*+\')*+>/', $markup, $match, 0, $open ) ) {
					return $unfinished;
				}
				$pos = $open + strlen( $match[0] );
				if ( preg_match( '/\A<!ENTITY\s+(%\s+)?([A-Za-z_][\w.-]*)\s+(?:"([^"]*)"|\'([^\']*)\')/', $match[0], $entity ) ) {
					$value = self::decode_entities( $entity[3] . ( $entity[4] ?? '' ) );
					// Markup inside an entity, or declarations inside a parameter entity, is parsed where it is used.
					if ( '' !== self::svg_markup_active( $value, $state, true )[0] ) {
						return [ 'markup', 0 ];
					}
					if ( '' === $entity[1] ) {
						$state['entities'][ '&' . $entity[2] . ';' ] = substr( self::strip_url_space( $value ), 0, self::SVG_ENTITY_LIMIT );
					}
				} elseif ( 0 === strncasecmp( $match[0], '<!ATTLIST', 9 ) && self::is_active_attlist( $match[0], $state['entities'] ) ) {
					return [ 'markup', 0 ];
				}
				continue;
			}
			if ( '!' === $markup[ $open + 1 ] || '?' === $markup[ $open + 1 ] ) {
				$close = strpos( $markup, '>', $open );
				if ( false === $close ) {
					return $unfinished;
				}
				// An XSL stylesheet replaces the document, scripts included.
				if ( preg_match( '/\A<\?xml-stylesheet\b[^>]*xsl/i', substr( $markup, $open, $close - $open ) ) ) {
					return [ 'markup', 0 ];
				}
				$pos = $close + 1;
				continue;
			}
			if ( ! preg_match( '/\G<([A-Za-z_][\w.:-]*)/', $markup, $name, 0, $open ) ) {
				$pos = $open + 1;
				continue;
			}

			$i = $open + strlen( $name[0] );
			if ( $i >= $length ) {
				return $unfinished;
			}
			[ $prefix, $element ] = self::split_name( $name[1] );
			$state['root'] = $state['root'] || 'svg' === $element;
			$active        = in_array( $element, self::SVG_ACTIVE_ELEMENTS, true );
			// An unprefixed name runs once a page inlines the file, whatever the default namespace.
			if ( $active && '' === $prefix ) {
				return [ 'markup', 0 ];
			}
			while ( true ) {
				$i += strspn( $markup, self::SVG_SPACE . '/', $i );
				if ( $i >= $length ) {
					return $unfinished;
				}
				if ( '>' === $markup[ $i ] ) {
					break;
				}
				if ( '"' === $markup[ $i ] || "'" === $markup[ $i ] ) {
					// Stray quoted text where a name belongs.
					$close = strpos( $markup, $markup[ $i ], $i + 1 );
					if ( false === $close ) {
						return $unfinished;
					}
					$i = $close + 1;
					continue;
				}

				$size      = strcspn( $markup, self::SVG_SPACE . '/>="\'', $i );
				$attribute = strtolower( substr( $markup, $i, $size ) );
				$i        += $size + strspn( $markup, self::SVG_SPACE, $i + $size );
				if ( $i >= $length ) {
					return $unfinished;
				}
				if ( '=' !== $markup[ $i ] ) {
					continue;
				}
				// Handlers are never prefixed; a prefixed or unknown on* name is inert.
				if ( in_array( $attribute, self::SVG_EVENT_ATTRIBUTES, true ) ) {
					return [ 'markup', 0 ];
				}
				$i += 1 + strspn( $markup, self::SVG_SPACE, $i + 1 );
				if ( $i >= $length ) {
					return $unfinished;
				}

				$quoted = '"' === $markup[ $i ] || "'" === $markup[ $i ];
				$start  = $quoted ? $i + 1 : $i;
				$end    = $quoted ? strpos( $markup, $markup[ $i ], $start ) : $i + strcspn( $markup, self::SVG_SPACE . '>', $i );
				$end    = false === $end ? $length : $end;
				$local  = self::split_name( $attribute )[1];
				// A value the read cut off is checked as far as it goes.
				if ( in_array( $local, self::SVG_URL_ATTRIBUTES, true ) && self::is_script_url( substr( $markup, $start, $end - $start ), $state['entities'], 'values' === $local ) ) {
					return [ 'markup', 0 ];
				}
				if ( $end >= $length ) {
					return $unfinished;
				}
				if ( 0 === strncmp( $attribute, 'xmlns:', 6 ) ) {
					// Illustrator binds namespaces through entities such as &ns_svg;.
					$namespace = self::decode_entities( strtr( trim( substr( $markup, $start, $end - $start ) ), $state['entities'] ) );
					if ( in_array( $namespace, self::SVG_ACTIVE_NAMESPACES, true ) ) {
						$state['namespaces'][ substr( $attribute, 6 ) ] = true;
					}
				}
				$i = $quoted ? $end + 1 : $end;
			}
			// The tag may bind its own prefix, so a prefixed element is judged once its attributes are read.
			if ( $active && isset( $state['namespaces'][ $prefix ] ) ) {
				return [ 'markup', 0 ];
			}
			$pos = $i + 1;
		}

		return [ '', $length ];
	}

	/**
	 * Shrink an unfinished construct carried to the next read without changing the outcome.
	 */
	private static function svg_compact( string $carry ): string {
		if ( strlen( $carry ) <= self::SVG_BYTES ) {
			return $carry;
		}
		// Only the end marker matters inside a comment or CDATA.
		if ( 0 === strncmp( $carry, '<!--', 4 ) ) {
			return '<!-- ' . substr( $carry, -3 );
		}
		if ( 0 === strncmp( $carry, '<![CDATA[', 9 ) ) {
			return '<![CDATA[ ' . substr( $carry, -2 );
		}
		// Declarations and instructions stay whole; only a crafted one outgrows the carry limit.
		if ( ! preg_match( '/\A<[A-Za-z_]/', $carry ) ) {
			return $carry;
		}

		// Names stay. Closed values were already checked, and an open one keeps
		// its last list item only while that item could still become a scheme.
		return (string) preg_replace_callback(
			'/"[^"]*+"?|\'[^\']*+\'?/',
			static function ( array $match ): string {
				$quote = $match[0][0];
				if ( strlen( $match[0] ) > 1 && substr( $match[0], -1 ) === $quote ) {
					return $quote . $quote;
				}
				$value = self::decode_entities( substr( $match[0], 1 ) );
				$split = strrpos( $value, ';' );
				$item  = self::strip_url_space( false === $split ? $value : substr( $value, $split + 1 ) );
				if ( strlen( $item ) >= self::SVG_SCHEME_BYTES || strpbrk( $item, '"\'' ) !== false ) {
					return $quote . '#';
				}
				return $quote . ( false === $split ? '' : ';' ) . $item;
			},
			$carry
		);
	}

	/**
	 * A DTD default value applies to every matching element, so an ATTLIST can add a handler or a link.
	 *
	 * @param array<string,string> $entities
	 */
	private static function is_active_attlist( string $declaration, array $entities ): bool {
		foreach ( preg_split( '/[\s"\'()|]+/', strtolower( $declaration ) ) as $token ) {
			if ( in_array( $token, self::SVG_EVENT_ATTRIBUTES, true ) ) {
				return true;
			}
		}
		preg_match_all( '/"([^"]*)"|\'([^\']*)\'/', $declaration, $defaults, PREG_SET_ORDER );
		foreach ( $defaults as $default ) {
			if ( self::is_script_url( $default[1] . ( $default[2] ?? '' ), $entities, true ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * @return array{0:string,1:string} Lowercase prefix ('' when none) and local name.
	 */
	private static function split_name( string $name ): array {
		$parts = explode( ':', strtolower( $name ), 2 );
		return isset( $parts[1] ) ? $parts : [ '', $parts[0] ];
	}

	/**
	 * @param array<string,string> $entities
	 */
	private static function is_script_url( string $value, array $entities, bool $list ): bool {
		$value = self::strip_url_space( $value );
		for ( $pass = 0; $entities && $pass < 8 && false !== strpos( $value, '&' ); $pass++ ) {
			$expanded = (string) preg_replace_callback(
				'/&[A-Za-z_][\w.-]*;/',
				static function ( array $reference ) use ( $entities ): string {
					return $entities[ $reference[0] ] ?? $reference[0];
				},
				$value,
				self::SVG_ENTITY_LIMIT,
				$count
			);
			// Only a crafted value references this many entities.
			if ( self::SVG_ENTITY_LIMIT === $count ) {
				return true;
			}
			if ( $expanded === $value ) {
				break;
			}
			$value = $expanded;
		}
		$value = strtolower( self::strip_url_space( self::decode_entities( $value ) ) );

		// Any item of a SMIL values list can become the link; other attributes hold one URL.
		return 1 === preg_match( $list ? '/(?:\A|;)(?:javascript:|vbscript:|data:text\/html)/' : '/\A(?:javascript:|vbscript:|data:text\/html)/', $value );
	}

	/**
	 * @param string $header
	 * @return string
	 */
	private static function detect_magic_type( string $header ): string {
		if ( strncmp( $header, "\xFF\xD8\xFF", 3 ) === 0 ) {
			return 'jpg';
		}
		if ( strncmp( $header, "\x89PNG\x0D\x0A\x1A\x0A", 8 ) === 0 ) {
			return 'png';
		}
		if ( strncmp( $header, 'GIF87a', 6 ) === 0 || strncmp( $header, 'GIF89a', 6 ) === 0 ) {
			return 'gif';
		}
		if ( strlen( $header ) >= 12 && strncmp( $header, 'RIFF', 4 ) === 0 && substr( $header, 8, 4 ) === 'WEBP' ) {
			return 'webp';
		}
		if ( strncmp( $header, "\x00\x00\x01\x00", 4 ) === 0 ) {
			return 'ico';
		}

		return self::detect_text_payload_type( $header );
	}

	/**
	 * @param string $content
	 * @return string
	 */
	private static function detect_text_payload_type( string $content ): string {
		// PHP still runs after leading padding, so check everything read, not just the start.
		if ( BinaryContentChecker::contains_php_payload( $content ) ) {
			return 'php';
		}
		$sample = strtolower( substr( ltrim( self::strip_utf8_bom( $content ) ), 0, 256 ) );
		if ( strpos( $sample, '<!doctype html' ) !== false || strpos( $sample, '<html' ) !== false ) {
			return 'html';
		}
		if ( strpos( $sample, '<svg' ) !== false ) {
			return 'svg';
		}
		if ( preg_match( '/^[\x09\x0A\x0D\x20-\x7E]+$/', $sample ) ) {
			return 'text';
		}
		return '';
	}

	/**
	 * @param string $type
	 * @return bool
	 */
	private static function is_supported_image_type( string $type ): bool {
		return in_array( $type, [ 'jpg', 'png', 'gif', 'ico', 'webp' ], true );
	}

	/**
	 * @param string $file_path
	 * @return array<int,mixed>|null
	 */
	private static function read_image_size( string $file_path ) {
		$image_size = @getimagesize( $file_path );

		return is_array( $image_size ) ? $image_size : null;
	}

	/**
	 * @param array<int,mixed> $image_size
	 * @return string
	 */
	private static function image_type_from_getimagesize( array $image_size ): string {
		$type = isset( $image_size[2] ) ? (int) $image_size[2] : 0;
		switch ( $type ) {
			case IMAGETYPE_JPEG:
				return 'jpg';
			case IMAGETYPE_PNG:
				return 'png';
			case IMAGETYPE_GIF:
				return 'gif';
			case IMAGETYPE_ICO:
				return 'ico';
			default:
				if ( defined( 'IMAGETYPE_WEBP' ) && $type === IMAGETYPE_WEBP ) {
					return 'webp';
				}
				return '';
		}
	}

	/**
	 * @param string $extension
	 * @return array<int,string>
	 */
	private static function expected_mimes( string $extension ): array {
		switch ( $extension ) {
			case 'jpg':
				return [ 'image/jpeg' ];
			case 'png':
				return [ 'image/png' ];
			case 'gif':
				return [ 'image/gif' ];
			case 'webp':
				return [ 'image/webp' ];
			case 'ico':
				return [ 'image/x-icon', 'image/vnd.microsoft.icon' ];
			case 'svg':
				return [ 'image/svg+xml', 'text/xml', 'application/xml', 'text/plain' ];
			default:
				return [];
		}
	}

	private static function decode_entities( string $text ): string {
		return html_entity_decode( $text, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	}

	/**
	 * Browsers drop whitespace and control characters inside a URL scheme.
	 */
	private static function strip_url_space( string $text ): string {
		return (string) preg_replace( '/[\x00-\x20]+/', '', $text );
	}

	/**
	 * @param string $content
	 * @return string
	 */
	private static function strip_utf8_bom( string $content ): string {
		return strncmp( $content, "\xEF\xBB\xBF", 3 ) === 0 ? substr( $content, 3 ) : $content;
	}
}
