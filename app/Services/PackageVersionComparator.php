<?php

namespace App\Services;

class PackageVersionComparator
{
    /**
     * Determine whether an installed package version falls inside an OSV affected range or exact list.
     *
     * @param  array<int, string>|null  $exactVersions
     */
    public function isAffected(
        string $installed,
        ?string $introduced,
        ?string $fixed,
        ?array $exactVersions = null
    ): bool {
        if (! empty($exactVersions) && in_array($installed, $exactVersions, true)) {
            return true;
        }

        if ($introduced === null && $fixed === null) {
            return false;
        }

        if ($introduced !== null && $introduced !== '' && $introduced !== '0') {
            if ($this->compare($installed, $introduced) < 0) {
                return false;
            }
        }

        if ($fixed !== null && $fixed !== '') {
            return $this->compare($installed, $fixed) < 0;
        }

        // Introduced without a fix yet -> still vulnerable
        return true;
    }

    /**
     * Compare two Linux package versions (Debian/Ubuntu dpkg, Alpine apk, RHEL/Rocky rpm).
     * Returns -1 if $a < $b, 0 if $a == $b, 1 if $a > $b.
     */
    public function compare(string $a, string $b): int
    {
        if ($a === $b) {
            return 0;
        }

        [$epochA, $upstreamA, $revA] = $this->splitVersion($a);
        [$epochB, $upstreamB, $revB] = $this->splitVersion($b);

        if ($epochA !== $epochB) {
            return $epochA <=> $epochB;
        }

        $cmp = $this->compareSegment($upstreamA, $upstreamB);
        if ($cmp !== 0) {
            return $cmp;
        }

        return $this->compareSegment($revA, $revB);
    }

    /**
     * Split a Linux version string into [epoch, upstream, revision].
     *
     * @return array{0: int, 1: string, 2: string}
     */
    protected function splitVersion(string $version): array
    {
        $version = trim($version);
        $epoch = 0;

        $colonPos = strpos($version, ':');
        if ($colonPos !== false && ctype_digit(substr($version, 0, $colonPos))) {
            $epoch = (int) substr($version, 0, $colonPos);
            $version = substr($version, $colonPos + 1);
        }

        $lastHyphen = strrpos($version, '-');
        if ($lastHyphen !== false) {
            $upstream = substr($version, 0, $lastHyphen);
            $revision = substr($version, $lastHyphen + 1);
        } else {
            $upstream = $version;
            $revision = '';
        }

        return [$epoch, $upstream, $revision];
    }

    /**
     * Compare two version segments using dpkg-compatible alternating non-digit / digit rules
     * (handles tilde '~' sorting before everything, including end-of-string).
     */
    protected function compareSegment(string $a, string $b): int
    {
        $i = 0;
        $j = 0;
        $lenA = strlen($a);
        $lenB = strlen($b);

        while ($i < $lenA || $j < $lenB) {
            // 1. Compare non-digit prefixes character-by-character
            while (($i < $lenA && ! ctype_digit($a[$i])) || ($j < $lenB && ! ctype_digit($b[$j]))) {
                $charA = ($i < $lenA && ! ctype_digit($a[$i])) ? $a[$i] : '';
                $charB = ($j < $lenB && ! ctype_digit($b[$j])) ? $b[$j] : '';

                $ordA = $this->charOrder($charA);
                $ordB = $this->charOrder($charB);

                if ($ordA !== $ordB) {
                    return $ordA <=> $ordB;
                }

                if ($charA !== '') {
                    $i++;
                }
                if ($charB !== '') {
                    $j++;
                }
            }

            // 2. Skip leading zeros in numeric parts
            while ($i < $lenA && $a[$i] === '0') {
                $i++;
            }
            while ($j < $lenB && $b[$j] === '0') {
                $j++;
            }

            // 3. Extract contiguous digit runs and compare numerically (arbitrary precision via string)
            $startA = $i;
            while ($i < $lenA && ctype_digit($a[$i])) {
                $i++;
            }
            $numA = substr($a, $startA, $i - $startA);

            $startB = $j;
            while ($j < $lenB && ctype_digit($b[$j])) {
                $j++;
            }
            $numB = substr($b, $startB, $j - $startB);

            $lenNumA = strlen($numA);
            $lenNumB = strlen($numB);
            if ($lenNumA !== $lenNumB) {
                return $lenNumA <=> $lenNumB;
            }

            if ($numA !== $numB) {
                return strcmp($numA, $numB) < 0 ? -1 : 1;
            }
        }

        return 0;
    }

    /**
     * Character precedence matching dpkg/rpm rules:
     * '~' (-1) < end-of-segment (0) < letters (ord) < punctuation (ord + 256)
     */
    protected function charOrder(string $ch): int
    {
        if ($ch === '~') {
            return -1;
        }
        if ($ch === '') {
            return 0;
        }
        if (ctype_alpha($ch)) {
            return ord($ch);
        }

        return ord($ch) + 256;
    }
}
