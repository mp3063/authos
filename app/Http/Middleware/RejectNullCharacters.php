<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;

class RejectNullCharacters
{
    /**
     * PostgreSQL refuses null characters in jsonb and cuts text parameters at them.
     */
    public function handle(Request $request, Closure $next): Response
    {
        $field = $this->offendingField($request->query->all()) ?? $this->offendingField($request->input());

        if ($field !== null) {
            if (! $request->is('api/*') && ! $request->expectsJson()) {
                throw new BadRequestHttpException('Null characters are not allowed.');
            }

            throw ValidationException::withMessages([$field => 'Null characters are not allowed.']);
        }

        return $next($request);
    }

    /**
     * @param  array<array-key, mixed>  $input
     */
    private function offendingField(array $input, string $parent = ''): ?string
    {
        foreach ($input as $key => $value) {
            if (str_contains((string) $key, "\0")) {
                return $parent === '' ? 'input' : $parent;
            }

            $field = $parent === '' ? (string) $key : "{$parent}.{$key}";

            if (is_string($value) && str_contains($value, "\0")) {
                return $field;
            }

            $nested = is_array($value) ? $this->offendingField($value, $field) : null;

            if ($nested !== null) {
                return $nested;
            }
        }

        return null;
    }
}
