<?php

namespace App\Models;

use App\Models\Concerns\HasInvitationLifecycle;
use App\Models\Concerns\HasInvitationToken;
use Carbon\Carbon;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;

class Invitation extends Model
{
    use HasFactory;
    use HasInvitationLifecycle;
    use HasInvitationToken;

    protected $fillable = [
        'organization_id',
        'inviter_id',
        'email',
        'token',
        'role',
        'expires_at',
        'status',
        'metadata',
        'accepted_by',
        'accepted_at',
        'declined_at',
        'decline_reason',
        'cancelled_by',
        'cancelled_at',
    ];

    protected $hidden = [
        'token',
    ];

    protected function casts(): array
    {
        return [
            'expires_at' => 'datetime',
            'accepted_at' => 'datetime',
            'declined_at' => 'datetime',
            'cancelled_at' => 'datetime',
            'metadata' => 'array',
        ];
    }

    protected static function boot()
    {
        parent::boot();

        static::creating(function ($invitation) {
            if (empty($invitation->token)) {
                $invitation->token = Str::random(64);
            }
            if (empty($invitation->expires_at)) {
                $invitation->expires_at = Carbon::now()->addDays(7);
            }
            if (empty($invitation->status)) {
                $invitation->status = 'pending';
            }
        });

        // A new inviter answers for the role they see, not for a custom role somebody else chose
        static::updating(function (Invitation $invitation): void {
            if ($invitation->isDirty('inviter_id')) {
                $invitation->setAttribute('metadata', Arr::except((array) $invitation->getAttribute('metadata'), 'custom_role_id'));
            }
        });
    }

    /**
     * @return Attribute<string, string|null>
     */
    protected function email(): Attribute
    {
        return Attribute::set(fn (?string $email): ?string => $email === null ? null : User::normalizeEmail($email));
    }

    public function scopeForEmail(Builder $query, ?string $email): Builder
    {
        return $query->where('email', User::normalizeEmail((string) $email));
    }

    public function organization(): BelongsTo
    {
        return $this->belongsTo(Organization::class);
    }

    public function inviter(): BelongsTo
    {
        return $this->belongsTo(User::class, 'inviter_id');
    }

    public function acceptor(): BelongsTo
    {
        return $this->belongsTo(User::class, 'accepted_by');
    }

    public function acceptedBy(): BelongsTo
    {
        return $this->belongsTo(User::class, 'accepted_by');
    }

    public function cancelledBy(): BelongsTo
    {
        return $this->belongsTo(User::class, 'cancelled_by');
    }

    public function inviterName(): string
    {
        return (string) ($this->inviter ?? $this->organization)?->getAttribute('name');
    }

    public function hasActiveInviter(): bool
    {
        return $this->inviter instanceof User && ! $this->inviter->isDeactivated();
    }

    /**
     * Scope: For specific organization
     */
    public function scopeForOrganization(Builder $query, int $organizationId): Builder
    {
        return $query->where('organization_id', $organizationId);
    }
}
