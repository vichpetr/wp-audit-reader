<?php
/**
 * A source of known vulnerabilities.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Vulnerabilities;

/**
 * Looks up known vulnerabilities of one installed version. Only the slug and the version may leave the server.
 */
interface Source {

	/**
	 * Known issues that affect the given version.
	 *
	 * @param string $type    "plugin" or "theme".
	 * @param string $slug    Slug.
	 * @param string $version Installed version.
	 * @return array<int,array{id:string,title:string,fixed_in:string|null}>|false False when the source cannot answer.
	 */
	public function lookup( string $type, string $slug, string $version );
}
