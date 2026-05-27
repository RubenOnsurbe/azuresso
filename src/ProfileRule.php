<?php

namespace GlpiPlugin\Azuresso;

/**
 * Manages profile assignment rules for the Azure SSO plugin.
 *
 * Rules are stored in glpi_plugin_azuresso_profile_rules.
 * Two types:
 *   - domain : match by email domain  (e.g. "empresa.es")
 *   - group  : match by Azure AD group display name or ID
 */
class ProfileRule
{
    const TABLE = 'glpi_plugin_azuresso_profile_rules';

    const TYPE_DOMAIN = 'domain';
    const TYPE_GROUP = 'group';

    /**
     * Returns all rules ordered by priority ASC, then id ASC.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function getAll(): array
    {
        global $DB;

        $rules = [];
        $iter = $DB->request([
            'FROM' => self::TABLE,
            'ORDER' => ['priority ASC', 'id ASC'],
        ]);

        foreach ($iter as $row) {
            $rules[] = $row;
        }

        return $rules;
    }

    /**
     * Inserts a new rule.
     *
     * @param string $extraType  Optional second condition type ('domain'|'group'|'')
     * @param string $extraValue Optional second condition value (AND logic)
     */
    public static function add(
        string $type,
        string $value,
        int $profilesId,
        int $entitiesId = 0,
        int $isRecursive = 1,
        int $priority = 0,
        string $extraType = '',
        string $extraValue = ''
    ): bool {
        global $DB;

        $type = ($type === self::TYPE_GROUP) ? self::TYPE_GROUP : self::TYPE_DOMAIN;
        $value = trim($value);

        if ($value === '' || $profilesId <= 0) {
            return false;
        }

        // Normalise domain: strip leading @
        if ($type === self::TYPE_DOMAIN) {
            $value = ltrim($value, '@');
        }

        // Normalise extra condition
        $extraType = in_array($extraType, [self::TYPE_DOMAIN, self::TYPE_GROUP], true) ? $extraType : '';
        $extraValue = trim($extraValue);
        if ($extraType === self::TYPE_DOMAIN) {
            $extraValue = ltrim($extraValue, '@');
        }

        return (bool) $DB->insert(self::TABLE, [
            'rule_type' => $type,
            'rule_value' => $value,
            'profiles_id' => $profilesId,
            'entities_id' => $entitiesId,
            'is_recursive' => $isRecursive,
            'priority' => $priority,
            'extra_type' => $extraType !== '' ? $extraType : null,
            'extra_value' => $extraValue !== '' ? $extraValue : null,
        ]);
    }

    /**
     * Updates an existing rule by its ID.
     */
    public static function update(
        int $id,
        string $type,
        string $value,
        int $profilesId,
        int $entitiesId = 0,
        int $isRecursive = 1,
        int $priority = 0,
        string $extraType = '',
        string $extraValue = ''
    ): bool {
        global $DB;

        $type = ($type === self::TYPE_GROUP) ? self::TYPE_GROUP : self::TYPE_DOMAIN;
        $value = trim($value);

        if ($value === '' || $profilesId <= 0) {
            return false;
        }

        if ($type === self::TYPE_DOMAIN) {
            $value = ltrim($value, '@');
        }

        $extraType = in_array($extraType, [self::TYPE_DOMAIN, self::TYPE_GROUP], true) ? $extraType : '';
        $extraValue = trim($extraValue);
        if ($extraType === self::TYPE_DOMAIN) {
            $extraValue = ltrim($extraValue, '@');
        }

        return (bool) $DB->update(self::TABLE, [
            'rule_type' => $type,
            'rule_value' => $value,
            'profiles_id' => $profilesId,
            'entities_id' => $entitiesId,
            'is_recursive' => $isRecursive,
            'priority' => $priority,
            'extra_type' => $extraType !== '' ? $extraType : null,
            'extra_value' => $extraValue !== '' ? $extraValue : null,
        ], ['id' => $id]);
    }

    /**
     * Deletes a rule by its ID.
     */
    public static function delete(int $id): bool
    {
        global $DB;

        return (bool) $DB->delete(self::TABLE, ['id' => $id]);
    }

    /**
     * Finds the first matching rule for a given email and optional Azure group list.
     *
     * Primary and optional secondary conditions must BOTH match (AND logic).
     * Rules are evaluated in priority ASC order.
     *
     * @param  string   $email       User's email address (lowercase)
     * @param  string[] $groupNames  Azure AD group displayNames the user belongs to
     * @return array<string, mixed>|null  Matching rule row, or null if none matched
     */
    public static function findMatch(string $email, array $groupNames = []): ?array
    {
        $domain = strtolower(ltrim(strstr($email, '@'), '@'));
        $groupNamesLc = array_map('strtolower', $groupNames);

        foreach (self::getAll() as $rule) {
            // --- Primary condition ---
            $val = strtolower($rule['rule_value']);
            $primaryMatch = match ($rule['rule_type']) {
                self::TYPE_DOMAIN => $domain === $val,
                self::TYPE_GROUP => in_array($val, $groupNamesLc, true),
                default => false,
            };

            if (!$primaryMatch) {
                continue;
            }

            // --- Secondary condition (AND) — only if configured ---
            $extraType = $rule['extra_type'] ?? '';
            $extraValue = strtolower(trim((string) ($rule['extra_value'] ?? '')));

            if ($extraType !== '' && $extraType !== null && $extraValue !== '') {
                $extraMatch = match ($extraType) {
                    self::TYPE_DOMAIN => $domain === $extraValue,
                    self::TYPE_GROUP => in_array($extraValue, $groupNamesLc, true),
                    default => false,
                };

                if (!$extraMatch) {
                    continue;
                }
            }

            return $rule;
        }

        return null;
    }
}
