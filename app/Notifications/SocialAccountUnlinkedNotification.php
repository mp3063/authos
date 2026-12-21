<?php

namespace App\Notifications;

use App\Models\SocialAccount;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class SocialAccountUnlinkedNotification extends Notification implements ShouldQueue
{
    use Queueable;

    public function __construct(public string $provider)
    {
        $this->afterCommit();
    }

    /**
     * @return array<int, string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        $provider = (new SocialAccount(['provider' => $this->provider]))->getProviderDisplayName();

        return (new MailMessage)
            ->subject($provider.' was disconnected from your account - '.config('app.name'))
            ->greeting('Hello '.$notifiable->name.',')
            ->line($provider.' was disconnected from your account. It can no longer be used to sign in.')
            ->line('If you did not make this change, change your password and review your connected accounts.')
            ->action('Review connected accounts', route('account.connections'))
            ->salutation('Best regards, '.config('app.name'));
    }
}
