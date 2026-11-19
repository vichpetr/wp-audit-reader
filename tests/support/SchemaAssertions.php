<?php
/**
 * Assertions that validate output against the JSON Schemas shipped in schemas/.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Tests;

use JsonSchema\Validator;

/**
 * Schema assertion helpers for test cases.
 */
trait SchemaAssertions {

	/**
	 * Asserts that a value satisfies a schema file from the schemas directory.
	 *
	 * @param array<mixed> $value  Value to validate.
	 * @param string       $schema File name inside schemas/.
	 */
	protected function assert_matches_schema( array $value, string $schema = 'envelope.schema.json' ): void {
		$validator = new Validator();
		// phpcs:disable WordPress.WP.AlternativeFunctions.json_encode_json_encode, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- tests run without WordPress loaded.
		$instance = json_decode( (string) json_encode( $value ) );
		$schema   = json_decode( (string) file_get_contents( dirname( __DIR__, 2 ) . '/schemas/' . $schema ) );
		// phpcs:enable

		$validator->validate( $instance, $schema );

		$messages = array_map(
			static function ( array $error ): string {
				return $error['property'] . ': ' . $error['message'];
			},
			$validator->getErrors()
		);

		$this->assertTrue( $validator->isValid(), "Schema violations:\n" . implode( "\n", $messages ) );
	}
}
