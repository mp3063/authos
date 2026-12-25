<?php

namespace App\Notifications;

use App\Models\User;
use App\Services\Auth\EmailConfirmation;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class EmailConfirmationNotification extends Notification implements ShouldQueue
{
    use Queueable;

    /**
     * @return array<int, string>
     */
    public function via(User $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(User $notifiable): MailMessage
    {
        return (new MailMessage)
            ->subject('Confirm your email address')
            ->greeting('Hello '.$notifiable->name.',')
            ->line('An account was created with this email address. Confirm the address to be able to sign in.')
            ->action('Confirm your email', EmailConfirmation::link($notifiable))
            ->line('The link is valid for '.EmailConfirmation::LINK_HOURS.' hours. The page asks for the password chosen at sign-up.')
            ->line('If you did not create the account, do not confirm it. Nobody can sign in to it until you do.')
            ->salutation('Best regards, '.config('app.name'));
    }
}
