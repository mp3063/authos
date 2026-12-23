<?php

namespace App\Http\Requests;

use Illuminate\Http\Request;

class ImportForm
{
    /**
     * A short CSV file can be detected as plain text, so its extension decides.
     *
     * @param  list<string>  $extensions
     * @return list<string>
     */
    public static function fileRules(array $extensions): array
    {
        $allowed = implode(',', $extensions);

        return ['required', 'file', 'max:10240', "mimes:{$allowed},txt", "extensions:{$allowed}"];
    }

    /**
     * A multipart form can only send text.
     *
     * @param  list<string>  $flags
     */
    public static function readFlags(Request $request, array $flags): void
    {
        foreach ($flags as $flag) {
            if (in_array($request->input($flag), ['true', 'false'], true)) {
                $request->merge([$flag => $request->boolean($flag)]);
            }
        }
    }
}
