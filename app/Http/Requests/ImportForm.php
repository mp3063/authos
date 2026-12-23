<?php

namespace App\Http\Requests;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;

class ImportForm
{
    /**
     * A short CSV file can be detected as plain text, so its extension decides.
     *
     * @param  list<string>  $extensions
     * @return list<string|Closure>
     */
    public static function fileRules(array $extensions): array
    {
        $allowed = implode(',', $extensions);

        return ['bail', 'required', 'file', 'max:10240', "mimes:{$allowed},txt", "extensions:{$allowed}", self::refuseTextNamedExcel(...)];
    }

    private static function refuseTextNamedExcel(string $attribute, mixed $file, Closure $fail): void
    {
        if ($file instanceof UploadedFile
            && in_array(strtolower($file->getClientOriginalExtension()), ['xlsx', 'xls'], true)
            && str_starts_with((string) $file->getMimeType(), 'text/')) {
            $fail('The file is not an Excel file.');
        }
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
