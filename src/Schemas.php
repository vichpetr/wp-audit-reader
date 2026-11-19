<?php
/**
 * JSON Schemas shipped with the plugin.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Loads schemas and builds the flattened output schema WordPress validates against.
 */
final class Schemas {

	/**
	 * Loads a schema file from the schemas directory.
	 *
	 * @param string $name File name inside schemas/.
	 * @param string $dir  Schemas directory; defaults to the plugin's.
	 * @return array<string,mixed>
	 */
	public static function load( string $name, string $dir = '' ): array {
		$dir = '' === $dir ? dirname( __DIR__ ) . '/schemas' : $dir;
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- plugin's own schema file.
		$json   = file_get_contents( $dir . '/' . $name );
		$schema = false === $json ? null : json_decode( $json, true );

		return is_array( $schema ) ? $schema : array();
	}

	/**
	 * Envelope schema with the data part replaced and references resolved, so WordPress can validate it.
	 *
	 * @param array<string,mixed> $data_schema Schema of the data part.
	 * @param string              $dir         Schemas directory; defaults to the plugin's.
	 * @return array<string,mixed>
	 */
	public static function output( array $data_schema, string $dir = '' ): array {
		$envelope = self::load( 'envelope.schema.json', $dir );
		$finding  = $envelope['definitions']['finding'] ?? array();

		$envelope['properties']['findings']['items'] = self::clean( $finding );
		$envelope['properties']['data']              = self::clean( $data_schema );
		unset( $envelope['definitions'] );

		return self::clean( $envelope );
	}

	/**
	 * Removes keywords WordPress does not use in validation.
	 *
	 * @param array<string,mixed> $schema Schema.
	 * @return array<string,mixed>
	 */
	private static function clean( array $schema ): array {
		unset( $schema['$schema'], $schema['$id'], $schema['title'] );

		foreach ( $schema as $key => $value ) {
			if ( is_array( $value ) ) {
				$schema[ $key ] = self::clean_children( $value );
			}
		}

		return $schema;
	}

	/**
	 * Cleans nested schema arrays while keeping property names intact.
	 *
	 * @param array<mixed> $node Node.
	 * @return array<mixed>
	 */
	private static function clean_children( array $node ): array {
		foreach ( $node as $key => $value ) {
			if ( is_array( $value ) ) {
				$node[ $key ] = self::clean_children( $value );
			}
		}

		return $node;
	}
}
