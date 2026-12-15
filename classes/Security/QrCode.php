<?php

/**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 */

namespace APP\plugins\generic\ojsoneTwoFactor\classes\Security;

/**
 * Minimal QR Code encoder (ISO/IEC 18004): byte mode, error correction level
 * M, versions 1 to 20 (up to 666 bytes), automatic mask selection. It draws
 * an SVG, so it needs neither the gd extension nor any external library.
 *
 * The algorithm follows the structure of Project Nayuki's public reference
 * implementation (MIT License; see NOTICE).
 */
final class QrCode
{
    public const MAX_VERSION = 20;

    /** Error-correction codewords per block, level M, indexed by version. */
    private const ECC_PER_BLOCK = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26];
    /** Number of error-correction blocks, level M, indexed by version. */
    private const BLOCKS = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16];
    /** Format bits for level M. */
    private const ECC_FORMAT_BITS = 0;

    private int $version;
    private int $size;
    /** @var bool[][] modules[y][x], true is dark */
    private array $modules = [];
    /** @var bool[][] */
    private array $isFunction = [];

    private function __construct(int $version)
    {
        $this->version = $version;
        $this->size = $version * 4 + 17;
        $row = array_fill(0, $this->size, false);
        $this->modules = array_fill(0, $this->size, $row);
        $this->isFunction = array_fill(0, $this->size, $row);
    }

    /** @return bool[][] the module matrix, rows first */
    public static function matrix(string $data): array
    {
        return self::encode($data)->modules;
    }

    public static function svg(string $data, int $moduleSize = 6, int $quietZone = 4, string $title = ''): string
    {
        $qr = self::encode($data);
        $dimension = $qr->size + 2 * $quietZone;
        $path = '';
        for ($y = 0; $y < $qr->size; $y++) {
            $x = 0;
            while ($x < $qr->size) {
                if (!$qr->modules[$y][$x]) {
                    $x++;
                    continue;
                }
                $start = $x;
                while ($x < $qr->size && $qr->modules[$y][$x]) {
                    $x++;
                }
                $path .= 'M' . ($start + $quietZone) . ' ' . ($y + $quietZone) . 'h' . ($x - $start) . 'v1h-' . ($x - $start) . 'z';
            }
        }
        $pixels = $dimension * $moduleSize;
        $label = htmlspecialchars($title, ENT_QUOTES | ENT_XML1, 'UTF-8');
        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $dimension . ' ' . $dimension . '" width="' . $pixels . '" height="' . $pixels . '" role="img"'
            . ($label !== '' ? ' aria-label="' . $label . '"' : '') . ' shape-rendering="crispEdges">'
            . '<rect width="100%" height="100%" fill="#FFFFFF"/>'
            . '<path d="' . $path . '" fill="#000000"/></svg>';
    }

    private static function encode(string $data): self
    {
        $length = strlen($data);
        $version = null;
        for ($candidate = 1; $candidate <= self::MAX_VERSION; $candidate++) {
            $countBits = $candidate < 10 ? 8 : 16;
            if (4 + $countBits + 8 * $length <= self::dataCodewords($candidate) * 8) {
                $version = $candidate;
                break;
            }
        }
        if ($version === null) {
            throw new \LengthException('Data too long for a QR code.');
        }

        $bits = [];
        self::appendBits($bits, 0x4, 4);
        self::appendBits($bits, $length, $version < 10 ? 8 : 16);
        for ($i = 0; $i < $length; $i++) {
            self::appendBits($bits, ord($data[$i]), 8);
        }
        $capacity = self::dataCodewords($version) * 8;
        self::appendBits($bits, 0, min(4, $capacity - count($bits)));
        self::appendBits($bits, 0, (8 - count($bits) % 8) % 8);
        for ($pad = 0xEC; count($bits) < $capacity; $pad ^= 0xEC ^ 0x11) {
            self::appendBits($bits, $pad, 8);
        }
        $codewords = [];
        foreach (array_chunk($bits, 8) as $byte) {
            $value = 0;
            foreach ($byte as $bit) {
                $value = ($value << 1) | $bit;
            }
            $codewords[] = $value;
        }

        $qr = new self($version);
        $qr->drawFunctionPatterns();
        $qr->drawCodewords($qr->addErrorCorrection($codewords));

        $bestMask = 0;
        $bestPenalty = PHP_INT_MAX;
        for ($mask = 0; $mask < 8; $mask++) {
            $qr->applyMask($mask);
            $qr->drawFormatBits($mask);
            $penalty = $qr->penalty();
            if ($penalty < $bestPenalty) {
                $bestMask = $mask;
                $bestPenalty = $penalty;
            }
            $qr->applyMask($mask); // XOR again to undo
        }
        $qr->applyMask($bestMask);
        $qr->drawFormatBits($bestMask);
        return $qr;
    }

    private static function appendBits(array &$bits, int $value, int $length): void
    {
        for ($i = $length - 1; $i >= 0; $i--) {
            $bits[] = ($value >> $i) & 1;
        }
    }

    private static function rawDataModules(int $version): int
    {
        $result = (16 * $version + 128) * $version + 64;
        if ($version >= 2) {
            $alignments = intdiv($version, 7) + 2;
            $result -= (25 * $alignments - 10) * $alignments - 55;
            if ($version >= 7) {
                $result -= 36;
            }
        }
        return $result;
    }

    private static function dataCodewords(int $version): int
    {
        return intdiv(self::rawDataModules($version), 8) - self::ECC_PER_BLOCK[$version] * self::BLOCKS[$version];
    }

    private function addErrorCorrection(array $data): array
    {
        $blocks = self::BLOCKS[$this->version];
        $eccLength = self::ECC_PER_BLOCK[$this->version];
        $rawCodewords = intdiv(self::rawDataModules($this->version), 8);
        $shortBlocks = $blocks - $rawCodewords % $blocks;
        $shortLength = intdiv($rawCodewords, $blocks);
        $divisor = self::reedSolomonDivisor($eccLength);

        $dataBlocks = [];
        $eccBlocks = [];
        $offset = 0;
        for ($i = 0; $i < $blocks; $i++) {
            $length = $shortLength - $eccLength + ($i < $shortBlocks ? 0 : 1);
            $block = array_slice($data, $offset, $length);
            $offset += $length;
            $dataBlocks[] = $block;
            $eccBlocks[] = self::reedSolomonRemainder($block, $divisor);
        }

        $result = [];
        $longest = $shortLength - $eccLength + 1;
        for ($i = 0; $i < $longest; $i++) {
            foreach ($dataBlocks as $block) {
                if (isset($block[$i])) {
                    $result[] = $block[$i];
                }
            }
        }
        for ($i = 0; $i < $eccLength; $i++) {
            foreach ($eccBlocks as $block) {
                $result[] = $block[$i];
            }
        }
        return $result;
    }

    private static function reedSolomonDivisor(int $degree): array
    {
        $result = array_fill(0, $degree, 0);
        $result[$degree - 1] = 1;
        $root = 1;
        for ($i = 0; $i < $degree; $i++) {
            for ($j = 0; $j < $degree; $j++) {
                $result[$j] = self::gfMultiply($result[$j], $root);
                if ($j + 1 < $degree) {
                    $result[$j] ^= $result[$j + 1];
                }
            }
            $root = self::gfMultiply($root, 0x02);
        }
        return $result;
    }

    private static function reedSolomonRemainder(array $data, array $divisor): array
    {
        $result = array_fill(0, count($divisor), 0);
        foreach ($data as $byte) {
            $factor = $byte ^ array_shift($result);
            $result[] = 0;
            foreach ($divisor as $i => $coefficient) {
                $result[$i] ^= self::gfMultiply($coefficient, $factor);
            }
        }
        return $result;
    }

    private static function gfMultiply(int $x, int $y): int
    {
        $z = 0;
        for ($i = 7; $i >= 0; $i--) {
            $z = (($z << 1) ^ (($z >> 7) * 0x11D)) & 0xFF;
            $z ^= (($y >> $i) & 1) * $x;
        }
        return $z;
    }

    private function setFunction(int $x, int $y, bool $dark): void
    {
        $this->modules[$y][$x] = $dark;
        $this->isFunction[$y][$x] = true;
    }

    private function drawFunctionPatterns(): void
    {
        for ($i = 0; $i < $this->size; $i++) {
            $this->setFunction(6, $i, $i % 2 === 0);
            $this->setFunction($i, 6, $i % 2 === 0);
        }
        $this->drawFinder(3, 3);
        $this->drawFinder($this->size - 4, 3);
        $this->drawFinder(3, $this->size - 4);

        $positions = $this->alignmentPositions();
        $count = count($positions);
        for ($i = 0; $i < $count; $i++) {
            for ($j = 0; $j < $count; $j++) {
                $corner = ($i === 0 && $j === 0) || ($i === 0 && $j === $count - 1) || ($i === $count - 1 && $j === 0);
                if (!$corner) {
                    $this->drawAlignment($positions[$i], $positions[$j]);
                }
            }
        }
        $this->drawFormatBits(0); // reserve the area; overwritten after masking
        $this->drawVersion();
    }

    private function drawFinder(int $x, int $y): void
    {
        for ($dy = -4; $dy <= 4; $dy++) {
            for ($dx = -4; $dx <= 4; $dx++) {
                $distance = max(abs($dx), abs($dy));
                $xx = $x + $dx;
                $yy = $y + $dy;
                if ($xx >= 0 && $xx < $this->size && $yy >= 0 && $yy < $this->size) {
                    $this->setFunction($xx, $yy, $distance !== 2 && $distance !== 4);
                }
            }
        }
    }

    private function drawAlignment(int $x, int $y): void
    {
        for ($dy = -2; $dy <= 2; $dy++) {
            for ($dx = -2; $dx <= 2; $dx++) {
                $this->setFunction($x + $dx, $y + $dy, max(abs($dx), abs($dy)) !== 1);
            }
        }
    }

    private function alignmentPositions(): array
    {
        if ($this->version === 1) {
            return [];
        }
        $count = intdiv($this->version, 7) + 2;
        $step = (int) (ceil(($this->version * 4 + 4) / ($count * 2 - 2)) * 2);
        $result = [];
        for ($i = 0, $position = $this->size - 7; $i < $count - 1; $i++, $position -= $step) {
            array_unshift($result, $position);
        }
        array_unshift($result, 6);
        return $result;
    }

    private function drawFormatBits(int $mask): void
    {
        $data = (self::ECC_FORMAT_BITS << 3) | $mask;
        $remainder = $data;
        for ($i = 0; $i < 10; $i++) {
            $remainder = ($remainder << 1) ^ (($remainder >> 9) * 0x537);
        }
        $bits = (($data << 10) | ($remainder & 0x3FF)) ^ 0x5412;
        $bit = static fn(int $i): bool => (($bits >> $i) & 1) === 1;

        for ($i = 0; $i <= 5; $i++) {
            $this->setFunction(8, $i, $bit($i));
        }
        $this->setFunction(8, 7, $bit(6));
        $this->setFunction(8, 8, $bit(7));
        $this->setFunction(7, 8, $bit(8));
        for ($i = 9; $i < 15; $i++) {
            $this->setFunction(14 - $i, 8, $bit($i));
        }
        for ($i = 0; $i < 8; $i++) {
            $this->setFunction($this->size - 1 - $i, 8, $bit($i));
        }
        for ($i = 8; $i < 15; $i++) {
            $this->setFunction(8, $this->size - 15 + $i, $bit($i));
        }
        $this->setFunction(8, $this->size - 8, true);
    }

    private function drawVersion(): void
    {
        if ($this->version < 7) {
            return;
        }
        $remainder = $this->version;
        for ($i = 0; $i < 12; $i++) {
            $remainder = ($remainder << 1) ^ (($remainder >> 11) * 0x1F25);
        }
        $bits = ($this->version << 12) | ($remainder & 0xFFF);
        for ($i = 0; $i < 18; $i++) {
            $dark = (($bits >> $i) & 1) === 1;
            $a = $this->size - 11 + $i % 3;
            $b = intdiv($i, 3);
            $this->setFunction($a, $b, $dark);
            $this->setFunction($b, $a, $dark);
        }
    }

    private function drawCodewords(array $codewords): void
    {
        $total = count($codewords) * 8;
        $i = 0;
        for ($right = $this->size - 1; $right >= 1; $right -= 2) {
            if ($right === 6) {
                $right = 5;
            }
            for ($vertical = 0; $vertical < $this->size; $vertical++) {
                for ($j = 0; $j < 2; $j++) {
                    $x = $right - $j;
                    $upward = (($right + 1) & 2) === 0;
                    $y = $upward ? $this->size - 1 - $vertical : $vertical;
                    if (!$this->isFunction[$y][$x] && $i < $total) {
                        $this->modules[$y][$x] = (($codewords[$i >> 3] >> (7 - ($i & 7))) & 1) === 1;
                        $i++;
                    }
                }
            }
        }
    }

    private function applyMask(int $mask): void
    {
        for ($y = 0; $y < $this->size; $y++) {
            for ($x = 0; $x < $this->size; $x++) {
                if ($this->isFunction[$y][$x]) {
                    continue;
                }
                switch ($mask) {
                    case 0: $invert = ($x + $y) % 2 === 0; break;
                    case 1: $invert = $y % 2 === 0; break;
                    case 2: $invert = $x % 3 === 0; break;
                    case 3: $invert = ($x + $y) % 3 === 0; break;
                    case 4: $invert = (intdiv($x, 3) + intdiv($y, 2)) % 2 === 0; break;
                    case 5: $invert = ($x * $y) % 2 + ($x * $y) % 3 === 0; break;
                    case 6: $invert = (($x * $y) % 2 + ($x * $y) % 3) % 2 === 0; break;
                    default: $invert = ((($x + $y) % 2) + ($x * $y) % 3) % 2 === 0; break;
                }
                if ($invert) {
                    $this->modules[$y][$x] = !$this->modules[$y][$x];
                }
            }
        }
    }

    /** Penalty score of ISO/IEC 18004 §7.8.3; the mask with the lowest one is used. */
    private function penalty(): int
    {
        $size = $this->size;
        $m = $this->modules;
        $penalty = 0;
        $lines = [];
        for ($i = 0; $i < $size; $i++) {
            $lines[] = $m[$i];
            $lines[] = array_column($m, $i);
        }
        $finderA = [true, false, true, true, true, false, true, false, false, false, false];
        $finderB = [false, false, false, false, true, false, true, true, true, false, true];
        foreach ($lines as $line) {
            $run = 1;
            for ($i = 1; $i <= $size; $i++) {
                if ($i < $size && $line[$i] === $line[$i - 1]) {
                    $run++;
                    continue;
                }
                if ($run >= 5) {
                    $penalty += 3 + ($run - 5);
                }
                $run = 1;
            }
            for ($i = 0; $i + 11 <= $size; $i++) {
                $slice = array_slice($line, $i, 11);
                if ($slice === $finderA || $slice === $finderB) {
                    $penalty += 40;
                }
            }
        }
        $dark = 0;
        for ($y = 0; $y < $size; $y++) {
            for ($x = 0; $x < $size; $x++) {
                if ($m[$y][$x]) {
                    $dark++;
                }
                if ($x < $size - 1 && $y < $size - 1) {
                    $color = $m[$y][$x];
                    if ($color === $m[$y][$x + 1] && $color === $m[$y + 1][$x] && $color === $m[$y + 1][$x + 1]) {
                        $penalty += 3;
                    }
                }
            }
        }
        $total = $size * $size;
        $k = (int) ceil(abs($dark * 20 - $total * 10) / $total) - 1;
        return $penalty + max(0, $k) * 10;
    }
}
