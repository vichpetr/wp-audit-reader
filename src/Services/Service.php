<?php
/**
 * Contract of an audit service.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

/**
 * A read-only audit service, exposed later as one ability.
 */
interface Service {

	/**
	 * Ability slug, lowercase with hyphens.
	 */
	public function name(): string;

	/**
	 * Description for the agent: what it returns and when to call it.
	 */
	public function description(): string;

	/**
	 * JSON Schema of the input object.
	 *
	 * @return array<string,mixed>
	 */
	public function input_schema(): array;

	/**
	 * Name of the schema file for the data part of the output, inside schemas/.
	 */
	public function data_schema(): string;

	/**
	 * Runs the service.
	 *
	 * @param array<string,mixed> $input Validated input.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>,warnings:string[],next_cursor:?string}
	 */
	public function run( array $input ): array;
}
